//! What a server keeps to, so that a slow, stalled or silent peer costs it a bounded amount:
//! a count of connections, and a time for each part of a request.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Sleep;

/// The limits a server keeps to. [`LIMITS`] are the ones [`crate::serve`] and
/// [`crate::tcp::serve`] use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most connections served at once. One more is answered `503` and closed over HTTP,
    /// and closed at once over TCP and HTTPS. Each connection holds at most [`crate::MAX_BODY`]
    /// of a body or a stream, so this count times that is the most the bodies held take.
    pub connections: usize,
    /// How long a request's head may take to arrive: from when the connection opens, or from
    /// when the last answer on it was sent. A connection that has not sent a whole head by
    /// then is closed. It bounds a TLS handshake as well.
    pub head: Duration,
    /// How long a request's body may take to arrive once its head has; one that has not is
    /// answered `408`. Over TCP, how long a message may take from its first byte until it is
    /// whole; a connection whose message has not is closed.
    pub body: Duration,
    /// How long a write may wait for the peer to take any of it. A peer that takes nothing
    /// for that long has its connection closed.
    pub send: Duration,
    /// Over TCP, how long a connection with nothing on it is kept open.
    pub idle: Duration,
}

/// The limits unless a server is given others: 1,024 connections, thirty seconds for a head,
/// sixty for a body or a message, thirty for a write, and five minutes of nothing on a direct
/// connection ([`crate::tcp::IDLE`]).
pub const LIMITS: Limits = Limits {
    connections: 1024,
    head: Duration::from_secs(30),
    body: Duration::from_secs(60),
    send: Duration::from_secs(30),
    idle: crate::tcp::IDLE,
};

impl Default for Limits {
    fn default() -> Self {
        LIMITS
    }
}

/// How long a listener rests after it could not take a connection, as when the process has
/// no file descriptor left: the connection waits in the backlog until one is free.
const REST: Duration = Duration::from_millis(50);

/// The next connection on a listener, with its place among the connections served, or `None`
/// where every place is taken: the connection is the caller's to refuse. A connection the
/// listener could not take is not an end: the listener rests and takes the next.
pub(crate) async fn accepted(
    listener: &TcpListener,
    places: &Arc<Semaphore>,
) -> (TcpStream, Option<OwnedSemaphorePermit>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => return (stream, places.clone().try_acquire_owned().ok()),
            Err(e) => {
                let passing = matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::Interrupted
                );
                if !passing {
                    tokio::time::sleep(REST).await;
                }
            }
        }
    }
}

/// A connection whose writes fail once the peer has taken nothing for a while.
pub(crate) struct Watched<S> {
    inner: S,
    send: Duration,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl<S> Watched<S> {
    pub(crate) fn new(inner: S, send: Duration) -> Self {
        Self {
            inner,
            send,
            stalled: None,
        }
    }

    /// What a write that is waiting comes to: still waiting, or an error once it has waited
    /// for the limit.
    fn waiting<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        let send = self.send;
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(send)));
        match stalled.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the peer took nothing sent to it for the limit",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn done<T>(
        &mut self,
        outcome: Poll<io::Result<T>>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<T>> {
        match outcome {
            Poll::Pending => self.waiting(cx),
            ready => {
                self.stalled = None;
                ready
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let outcome = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.done(outcome, cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let outcome = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.done(outcome, cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let outcome = Pin::new(&mut self.inner).poll_flush(cx);
        self.done(outcome, cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let outcome = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.done(outcome, cx)
    }
}
