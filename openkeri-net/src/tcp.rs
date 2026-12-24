//! Messages over TCP, as a plain stream: the `tcp` scheme of an endpoint.
//!
//! A CESR stream frames itself, so the bytes go on the connection as they
//! are and the answers come back the same way. One thing a stream does not
//! say is where a message's attachments end, since more may follow. So a
//! message is handed on once the next one starts behind it, and the last
//! one once the connection has been quiet for a moment or has closed.

use std::sync::Arc;
use std::time::Duration;

use openkeri::http::Url;
use openkeri::{stream, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{timeout, timeout_at, Instant};

use crate::limits::{accepted, Watched};
use crate::server::apart;
use crate::{failed, Handler, Limits, LIMITS, MAX_BODY};

/// How long a connection is quiet before the last message on it is taken as whole.
pub const QUIET: Duration = Duration::from_millis(100);

/// How long a connection with nothing on it is kept open.
pub const IDLE: Duration = Duration::from_secs(300);

/// How long an exchange with no wait may take to connect and send its stream.
pub const SEND: Duration = Duration::from_secs(30);

/// Sends a stream to a `tcp` URL and gives what comes back: the bytes that arrive until the
/// connection closes, or has been quiet for three times [`QUIET`] after an answer started.
/// An answer larger than [`MAX_BODY`] is an error.
/// `wait` is the longest to wait for an answer to start. With no wait nothing is read, and the
/// connection is held open for three times [`QUIET`] so that the other end takes the stream.
///
/// The whole exchange, connecting and sending included, ends within `wait` and three times
/// [`QUIET`] more; with no wait, connecting and sending end within [`SEND`]. No answer by then
/// is an empty one. An answer still arriving then, or one the connection failed in the middle
/// of, is an error: a part of an answer is not given as if it were whole.
pub async fn exchange(url: &str, bytes: &[u8], wait: Duration) -> Result<Vec<u8>> {
    let url = Url::parse(url)?;
    if url.scheme != "tcp" {
        return failed("not a tcp URL", &url.scheme);
    }
    let started = Instant::now();
    let (until, deadline) = match wait.is_zero() {
        true => (started + SEND, started + SEND),
        false => (started + wait, started + wait + QUIET * 3),
    };
    let connecting = TcpStream::connect((url.host.as_str(), url.port));
    let mut connection = match timeout_at(deadline, connecting).await {
        Ok(Ok(connection)) => connection,
        _ => return failed("no connection", format!("{}:{}", url.host, url.port)),
    };
    match timeout_at(deadline, connection.write_all(bytes)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return failed("the stream could not be sent", e),
        Err(_) => {
            return failed(
                "the stream could not be sent",
                "the other end took it too slowly",
            )
        }
    }
    // The connection stays open while the other end works: keripy drops a connection that
    // closes before it has taken what arrived on it, and what arrived with it.
    let mut back = Vec::new();
    if wait.is_zero() {
        tokio::time::sleep(QUIET * 3).await;
        return Ok(back);
    }
    let mut buffer = [0u8; 8192];
    // Quiet inside a frame is a stream still on its way.
    let whole = |back: &[u8]| stream::cut(back).1 == back.len();
    loop {
        let patience = match back.is_empty() {
            true => until,
            false => Instant::now() + QUIET * 3,
        };
        match timeout_at(patience.min(deadline), connection.read(&mut buffer)).await {
            Ok(Ok(n)) if n > 0 => {
                // An answer cut short at the limit would read as a whole one.
                if back.len() + n > MAX_BODY {
                    return failed("the answer is larger than is read", MAX_BODY);
                }
                back.extend_from_slice(&buffer[..n]);
            }
            // Closed: what came is the answer.
            Ok(Ok(_)) => break,
            Ok(Err(e)) => match back.is_empty() || whole(&back) {
                true => break,
                false => return failed("the connection failed in the middle of the answer", e),
            },
            // Quiet, or out of time: whole, what came is the answer.
            Err(_) if back.is_empty() || whole(&back) => break,
            Err(_) if patience > deadline => {
                return failed("the answer did not end in time", back.len())
            }
            Err(_) => {}
        }
    }
    Ok(back)
}

/// Takes streams on a listener and hands the messages on each connection to the handler, whose
/// answers go back on the same connection, until the task is dropped. It keeps to
/// [`crate::LIMITS`]: a connection with nothing on it for [`IDLE`] is closed, and so is one
/// whose message is not whole a minute after its first byte, or that takes nothing of an answer
/// for thirty seconds. It does not end of itself: a connection it could not take, as when the
/// process has no file descriptor left, is taken once it can be.
pub async fn serve(listener: TcpListener, handler: Arc<dyn Handler>) -> std::io::Result<()> {
    serve_with(listener, handler, LIMITS).await
}

/// As [`serve`], with another limit on how long a connection with nothing on it is kept open.
pub async fn serve_for(
    listener: TcpListener,
    handler: Arc<dyn Handler>,
    idle: Duration,
) -> std::io::Result<()> {
    serve_with(listener, handler, Limits { idle, ..LIMITS }).await
}

/// As [`serve`], with other limits. A connection over the count is closed at once: a stream
/// has no way to say why.
pub async fn serve_with(
    listener: TcpListener,
    handler: Arc<dyn Handler>,
    limits: Limits,
) -> std::io::Result<()> {
    let places = Arc::new(Semaphore::new(limits.connections));
    loop {
        let (connection, place) = accepted(&listener, &places).await;
        if let Some(place) = place {
            let handler = handler.clone();
            tokio::spawn(async move {
                connected(Watched::new(connection, limits.send), handler, limits).await;
                drop(place);
            });
        }
    }
}

async fn connected(mut connection: Watched<TcpStream>, handler: Arc<dyn Handler>, limits: Limits) {
    let (mut held, mut buffer) = (Vec::new(), [0u8; 8192]);
    let mut last = Instant::now();
    // When what is held started: its first byte, or the last time a message was taken from it.
    let mut begun = last;
    // Cutting reads all that is held, so it is done again only once what is held has doubled
    // since the last cut, or on a quiet spell after more has come: over a connection the cuts
    // read a few times what arrives, not that over again for every read.
    let (mut mark, mut fresh, mut whole) = (0, false, false);
    loop {
        let read = timeout(QUIET, connection.read(&mut buffer)).await;
        let take = match read {
            Ok(Ok(n)) if n > 0 => {
                last = Instant::now();
                if held.is_empty() {
                    begun = last;
                }
                held.extend_from_slice(&buffer[..n]);
                if held.len() > MAX_BODY {
                    return;
                }
                fresh = true;
                if held.len() >= 2 * mark {
                    // Every message with another behind it is whole.
                    let (before, end) = stream::cut(&held);
                    (fresh, whole) = (false, end == held.len());
                    before
                } else {
                    0
                }
            }
            // Closed or failed: what is held is all there will be.
            Ok(_) => {
                let back = apart(move || handler.stream(&held)).await;
                let _ = connection.write_all(&back).await;
                return;
            }
            // Quiet: the last message is whole where the stream ends on a frame.
            Err(_) => {
                let mut before = 0;
                if fresh {
                    let end;
                    (before, end) = stream::cut(&held);
                    (fresh, whole) = (false, end == held.len());
                }
                if whole {
                    held.len()
                } else {
                    before
                }
            }
        };
        if take > 0 {
            let rest = held.split_off(take);
            let (whole_ones, to) = (std::mem::replace(&mut held, rest), handler.clone());
            let back = apart(move || to.stream(&whole_ones)).await;
            begun = Instant::now();
            whole &= !held.is_empty();
            if connection.write_all(&back).await.is_err() {
                return;
            }
        }
        if !fresh {
            // What is held now was all cut through.
            mark = held.len();
        }
        if last.elapsed() > limits.idle {
            return;
        }
        // A message that does not come whole in time, as one sent a byte at a time, is not
        // waited for.
        if !held.is_empty() && begun.elapsed() > limits.body {
            return;
        }
    }
}
