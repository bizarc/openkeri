//! Messages over TCP and TLS: each is four bytes of its length, most significant first, and
//! then its bytes. A connection has as many as its sender writes. This is the framing
//! `tsp_sdk` uses for both (the default of tokio's length-delimited codec).

use std::sync::Arc;
use std::time::Duration;

use openkeri::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::{failed, Address, Arrival, Event, Limits, Scheme, Transport, MAX_MESSAGE};

/// A sender's connection.
pub(crate) enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl Stream {
    /// Whether the peer has closed the connection. A write soon after the peer closed can
    /// be taken by the system and lost, so a sender looks before it writes.
    ///
    /// Over TCP the socket is looked at without taking a byte from it. Over TLS that is not
    /// enough: the session's tickets wait there unread and hide the close behind them. So
    /// the session reads, once and without waiting, which takes the tickets in. The peer of
    /// a sender sends no messages back, so bytes of its own on the connection are a fault.
    async fn gone(&mut self) -> bool {
        let mut byte = [0u8; 1];
        // Polled once: with nothing to read the connection is open and quiet.
        match self {
            Stream::Plain(tcp) => !matches!(
                timeout(Duration::ZERO, tcp.peek(&mut byte)).await,
                Ok(Ok(1..)) | Err(_)
            ),
            Stream::Tls(tls) => timeout(Duration::ZERO, tls.read(&mut byte)).await.is_ok(),
        }
    }

    async fn write(&mut self, message: &[u8]) -> std::io::Result<()> {
        match self {
            Stream::Plain(tcp) => write_frame(tcp, message).await,
            Stream::Tls(tls) => write_frame(tls, message).await,
        }
    }

    pub(crate) async fn close(self) {
        match self {
            Stream::Plain(mut tcp) => drop(tcp.shutdown().await),
            Stream::Tls(mut tls) => drop(tls.shutdown().await),
        }
    }
}

/// Opens a connection to a `tcp` or `tls` address.
pub(crate) async fn connect(transport: &Transport, address: &Address) -> Result<Stream> {
    let limit = transport.limits.send;
    let opening = TcpStream::connect((address.host.as_str(), address.port));
    let tcp = match timeout(limit, opening).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => return failed("no connection", format!("{address}: {e}")),
        Err(_) => return failed("no connection in time", address),
    };
    // A message goes out when it is written, not when more follows it.
    let _ = tcp.set_nodelay(true);
    if address.scheme == Scheme::Tcp {
        return Ok(Stream::Plain(tcp));
    }
    let Ok(name) = ServerName::try_from(address.host.clone()) else {
        return failed("not a host name", &address.host);
    };
    let connector = TlsConnector::from(transport.client.clone());
    match timeout(limit, connector.connect(name, tcp)).await {
        Ok(Ok(tls)) => Ok(Stream::Tls(Box::new(tls))),
        Ok(Err(e)) => failed("the TLS handshake failed", e),
        Err(_) => failed("no TLS handshake in time", address),
    }
}

/// Sends one message on the sender's connection, which is opened where there is none or the
/// peer has closed it, and once more where the write fails.
pub(crate) async fn send(
    transport: &Transport,
    address: &Address,
    stream: &mut Option<Stream>,
    message: &[u8],
) -> Result<()> {
    if let Some(open) = stream.as_mut() {
        if open.gone().await {
            *stream = None;
        }
    }
    let mut fault = String::new();
    for _ in 0..2 {
        let mut open = match stream.take() {
            Some(open) => open,
            None => connect(transport, address).await?,
        };
        match timeout(transport.limits.send, open.write(message)).await {
            Ok(Ok(())) => {
                *stream = Some(open);
                return Ok(());
            }
            Ok(Err(e)) => fault = e.to_string(),
            Err(_) => fault = "the peer took none of it in time".into(),
        }
    }
    failed(
        "the message could not be sent",
        format!("{address}: {fault}"),
    )
}

async fn write_frame<S: AsyncWrite + Unpin>(stream: &mut S, message: &[u8]) -> std::io::Result<()> {
    let length = u32::try_from(message.len()).expect("a message is at most 8 MiB");
    // One write for the length and the message, so that neither travels alone.
    let mut frame = Vec::with_capacity(4 + message.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(message);
    stream.write_all(&frame).await?;
    stream.flush().await
}

/// The next frame of a connection. `Ok(None)` where the peer closed it between frames or
/// sent nothing for `limits.idle`.
pub(crate) async fn read_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    limits: Limits,
) -> std::result::Result<Option<Vec<u8>>, String> {
    let mut first = [0u8; 1];
    match timeout(limits.idle, stream.read(&mut first)).await {
        Ok(Ok(0)) | Err(_) => return Ok(None),
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(format!("the connection failed: {e}")),
    }
    let whole = async {
        let mut rest = [0u8; 3];
        stream.read_exact(&mut rest).await?;
        let length = u32::from_be_bytes([first[0], rest[0], rest[1], rest[2]]) as usize;
        if length == 0 || length > MAX_MESSAGE {
            return Ok(Err(length));
        }
        let mut message = vec![0u8; length];
        stream.read_exact(&mut message).await?;
        Ok::<_, std::io::Error>(Ok(message))
    };
    match timeout(limits.message, whole).await {
        Ok(Ok(Ok(message))) => Ok(Some(message)),
        Ok(Ok(Err(0))) => Err("a frame of no bytes is no message".into()),
        Ok(Ok(Err(length))) => Err(format!(
            "a frame of {length} bytes is longer than the {MAX_MESSAGE} that are read"
        )),
        Ok(Err(_)) => Err("the connection ended inside a message".into()),
        Err(_) => Err("a message was not whole in time".into()),
    }
}

/// Serves a listener: each connection's frames are given as messages, until the peer closes
/// it, it is quiet for too long, or a frame is at fault.
pub(crate) async fn listen(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    limits: Limits,
    arrived: mpsc::Sender<Arrival>,
) {
    let places = Arc::new(Semaphore::new(limits.connections));
    // The connections end with this task: dropping the set stops each.
    let mut connections = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            Some(_) = connections.join_next() => continue,
        };
        let Ok((stream, peer)) = accepted else {
            // Out of descriptors, or the like: wait, and do not spin.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let peer = peer.to_string();
        let Ok(place) = places.clone().try_acquire_owned() else {
            drop(stream);
            if arrived
                .send(Arrival::Event(Event::Full { peer }))
                .await
                .is_err()
            {
                return;
            }
            continue;
        };
        let (acceptor, arrived) = (acceptor.clone(), arrived.clone());
        connections.spawn(async move {
            let fault = match acceptor {
                None => serve(stream, limits, &peer, &arrived).await,
                Some(acceptor) => match timeout(limits.message, acceptor.accept(stream)).await {
                    Ok(Ok(stream)) => serve(stream, limits, &peer, &arrived).await,
                    Ok(Err(e)) => Some(format!("the TLS handshake failed: {e}")),
                    Err(_) => Some("no TLS handshake in time".into()),
                },
            };
            if let Some(why) = fault {
                let _ = arrived
                    .send(Arrival::Event(Event::Dropped { peer, why }))
                    .await;
            }
            drop(place);
        });
    }
}

/// One connection's frames. Gives the fault that ended it, where one did.
async fn serve<S: AsyncRead + Unpin>(
    mut stream: S,
    limits: Limits,
    peer: &str,
    arrived: &mpsc::Sender<Arrival>,
) -> Option<String> {
    loop {
        match read_frame(&mut stream, limits).await {
            Ok(Some(bytes)) => {
                let message = Arrival::Message {
                    bytes,
                    peer: peer.to_string(),
                    path: None,
                    id: None,
                };
                if arrived.send(message).await.is_err() {
                    return None;
                }
            }
            Ok(None) => return None,
            Err(why) => return Some(why),
        }
    }
}
