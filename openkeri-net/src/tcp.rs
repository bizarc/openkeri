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
use tokio::time::{timeout, Instant};

use crate::{failed, Handler, MAX_BODY};

/// How long a connection is quiet before the last message on it is taken as whole.
pub const QUIET: Duration = Duration::from_millis(100);

/// How long a connection with nothing on it is kept open.
pub const IDLE: Duration = Duration::from_secs(300);

/// Sends a stream to a `tcp` URL and gives what comes back: the bytes that arrive until the
/// connection closes, or has been quiet for three times [`QUIET`] after an answer started.
/// An answer larger than [`MAX_BODY`] is an error.
/// `wait` is the longest to wait for an answer to start. With no wait nothing is read, and the
/// connection is held open for three times [`QUIET`] so that the other end takes the stream.
pub async fn exchange(url: &str, bytes: &[u8], wait: Duration) -> Result<Vec<u8>> {
    let url = Url::parse(url)?;
    if url.scheme != "tcp" {
        return failed("not a tcp URL", &url.scheme);
    }
    let Ok(mut connection) = TcpStream::connect((url.host.as_str(), url.port)).await else {
        return failed("no connection", format!("{}:{}", url.host, url.port));
    };
    if let Err(e) = connection.write_all(bytes).await {
        return failed("the stream could not be sent", e);
    }
    // The connection stays open while the other end works: keripy drops a connection that
    // closes before it has taken what arrived on it, and what arrived with it.
    let mut back = Vec::new();
    if wait.is_zero() {
        tokio::time::sleep(QUIET * 3).await;
        return Ok(back);
    }
    let mut buffer = [0u8; 8192];
    loop {
        let patience = match back.is_empty() {
            true => wait,
            false => QUIET * 3,
        };
        match timeout(patience, connection.read(&mut buffer)).await {
            Ok(Ok(n)) if n > 0 => {
                // An answer cut short at the limit would read as a whole one.
                if back.len() + n > MAX_BODY {
                    return failed("the answer is larger than is read", MAX_BODY);
                }
                back.extend_from_slice(&buffer[..n]);
            }
            // Closed, failed, or quiet.
            Ok(_) => break,
            Err(_) => {
                // Quiet inside a frame is a stream still on its way.
                let whole = stream::cut(&back).1 == back.len();
                if back.is_empty() || whole {
                    break;
                }
            }
        }
    }
    Ok(back)
}

/// Takes streams on a listener and hands the messages on each connection to the handler, whose
/// answers go back on the same connection, until the task is dropped. A connection with
/// nothing on it for [`IDLE`] is closed.
pub async fn serve(listener: TcpListener, handler: Arc<dyn Handler>) -> std::io::Result<()> {
    serve_for(listener, handler, IDLE).await
}

/// As [`serve`], with another limit on how long a connection with nothing on it is kept open.
pub async fn serve_for(
    listener: TcpListener,
    handler: Arc<dyn Handler>,
    idle: Duration,
) -> std::io::Result<()> {
    loop {
        let (connection, _) = listener.accept().await?;
        tokio::spawn(connected(connection, handler.clone(), idle));
    }
}

async fn connected(mut connection: TcpStream, handler: Arc<dyn Handler>, idle: Duration) {
    let (mut held, mut buffer) = (Vec::new(), [0u8; 8192]);
    let mut last = Instant::now();
    // Cutting reads all that is held, so it is done again only once what is held has doubled
    // since the last cut, or on a quiet spell after more has come: over a connection the cuts
    // read a few times what arrives, not that over again for every read.
    let (mut mark, mut fresh, mut whole) = (0, false, false);
    loop {
        let read = timeout(QUIET, connection.read(&mut buffer)).await;
        let take = match read {
            Ok(Ok(n)) if n > 0 => {
                last = Instant::now();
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
                let _ = connection.write_all(&handler.stream(&held)).await;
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
            let back = handler.stream(&held[..take]);
            held.drain(..take);
            whole &= !held.is_empty();
            if connection.write_all(&back).await.is_err() {
                return;
            }
        }
        if !fresh {
            // What is held now was all cut through.
            mark = held.len();
        }
        if last.elapsed() > idle {
            return;
        }
    }
}
