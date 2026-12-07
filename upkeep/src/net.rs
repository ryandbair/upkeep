//! TCP for the servers of `upkeep` (the log, updates, the bus capture), over the network stack
//! of the Matter stack: [`Enet`] for `embassy-net` (Wi-Fi, Ethernet), [`Ot`] for OpenThread
//! (Thread, with the `openthread` feature).
//!
//! A server is a [`Tcp::serve`] loop that hands each connection to a session; the stack takes
//! care of listening, accepting, the socket buffers, and ending the connection the way the
//! session says ([`End`]).

use core::net::{Ipv4Addr, SocketAddr};

use defmt::warn;
use embassy_futures::select::{Either, select};
use embassy_time::Duration;
use embedded_io_async::{Read, Write};

/// How a session ended: how to end its connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The session is over: close the connection cleanly.
    Close,
    /// The client is gone, or broke the protocol: reset the connection.
    Abort,
}

/// The socket buffers of a server, for stacks that take them from the application
/// (`embassy-net`); others have their own.
pub struct Buffers<'a> {
    pub rx: &'a mut [u8],
    pub tx: &'a mut [u8],
}

/// The TCP of a network stack, as the servers use it.
#[allow(async_fn_in_trait)]
pub trait Tcp {
    type Socket<'s>: Read + Write;

    /// Serve the connections to `port` one at a time with `session`, which gets the connection
    /// and the address of the client, until the session returns `false` with its [`End`], or the
    /// stack has no socket left (logged, as `name`). A connection that stalls for `timeout`
    /// while sending counts as broken. With `takeover`, a new client ends the session of the
    /// current one, whose connection is closed cleanly.
    async fn serve(
        &self,
        name: &'static str,
        port: u16,
        timeout: Duration,
        takeover: bool,
        buffers: Buffers<'_>,
        session: impl AsyncFnMut(&mut Self::Socket<'_>, SocketAddr) -> (End, bool),
    );
}

/// The TCP of an `embassy-net` stack.
pub struct Enet<'d>(pub embassy_net::Stack<'d>);

impl<'d> Tcp for Enet<'d> {
    type Socket<'s> = embassy_net::tcp::TcpSocket<'s, 'd>;

    async fn serve(
        &self,
        name: &'static str,
        port: u16,
        timeout: Duration,
        takeover: bool,
        buffers: Buffers<'_>,
        mut session: impl AsyncFnMut(&mut Self::Socket<'_>, SocketAddr) -> (End, bool),
    ) {
        use embassy_net::tcp::{TcpListener, TcpSocket};

        let Buffers { rx, tx } = buffers;
        let Ok(mut listener) = TcpListener::new(self.0) else {
            warn!("{=str}: no TCP listener left", name);
            return;
        };
        if let Err(e) = listener.listen(port) {
            warn!("{=str}: cannot listen: {}", name, e);
            return;
        }

        loop {
            let Ok(token) = listener.accept().await else {
                return;
            };
            let Ok(mut socket) = TcpSocket::new(self.0, &mut *rx, &mut *tx) else {
                warn!("{=str}: no TCP socket left", name);
                return;
            };
            socket.set_timeout(Some(timeout));
            if socket.accept(token).await.is_err() {
                continue;
            }
            let peer = socket
                .remote_addr()
                .map_or(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0), Into::into);

            let (end, more) = if takeover {
                match select(session(&mut socket, peer), listener.wait_accept_ready()).await {
                    Either::First(ended) => ended,
                    Either::Second(()) => (End::Close, true),
                }
            } else {
                session(&mut socket, peer).await
            };

            match end {
                End::Close => socket.close(),
                End::Abort => socket.abort(),
            }
            let _ = socket.flush().await;

            if !more {
                return;
            }
        }
    }
}

#[cfg(feature = "openthread")]
pub use ot::{Ot, OtSocket};

#[cfg(feature = "openthread")]
mod ot {
    use core::future::pending;
    use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

    use defmt::warn;
    use embassy_futures::select::{Either, select};
    use embassy_time::{Duration, with_timeout};
    use embedded_io_async::{ErrorKind, ErrorType, Read, Write};
    use rs_matter_embassy::ot::openthread::{OpenThread, OtError, TcpListener, TcpSocket};

    use super::{Buffers, End, Tcp};

    /// The TCP of an OpenThread stack: its native TCP sockets, which the Thread driver of the
    /// Matter stack must be given (`EmbassyThread::with_tcp`), at least two per server that
    /// takes over (the current client, and the next one waiting).
    pub struct Ot<'d>(pub OpenThread<'d>);

    /// An OpenThread TCP connection, whose sending stalls for at most its timeout.
    pub struct OtSocket<'d> {
        socket: TcpSocket<'d>,
        timeout: Duration,
    }

    /// An error of an [`OtSocket`].
    #[derive(Debug, defmt::Format)]
    pub enum OtSocketError {
        Ot(OtError),
        /// Sending stalled for longer than the timeout.
        TimedOut,
    }

    impl core::fmt::Display for OtSocketError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::Ot(e) => write!(f, "OpenThread: {e:?}"),
                Self::TimedOut => f.write_str("sending timed out"),
            }
        }
    }

    impl core::error::Error for OtSocketError {}

    impl embedded_io_async::Error for OtSocketError {
        fn kind(&self) -> ErrorKind {
            match self {
                Self::Ot(_) => ErrorKind::Other,
                Self::TimedOut => ErrorKind::TimedOut,
            }
        }
    }

    impl ErrorType for OtSocket<'_> {
        type Error = OtSocketError;
    }

    impl Read for OtSocket<'_> {
        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
            self.socket.read(buf).await.map_err(OtSocketError::Ot)
        }
    }

    impl Write for OtSocket<'_> {
        async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
            with_timeout(self.timeout, self.socket.write(buf))
                .await
                .map_err(|_| OtSocketError::TimedOut)?
                .map_err(OtSocketError::Ot)
        }

        async fn flush(&mut self) -> Result<(), Self::Error> {
            with_timeout(self.timeout, self.socket.flush())
                .await
                .map_err(|_| OtSocketError::TimedOut)?
                .map_err(OtSocketError::Ot)
        }
    }

    impl<'d> Tcp for Ot<'d> {
        type Socket<'s> = OtSocket<'d>;

        async fn serve(
            &self,
            name: &'static str,
            port: u16,
            timeout: Duration,
            takeover: bool,
            _buffers: Buffers<'_>,
            mut session: impl AsyncFnMut(&mut Self::Socket<'_>, SocketAddr) -> (End, bool),
        ) {
            let local = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
            let listener = match TcpListener::bind(self.0.clone(), &local) {
                Ok(listener) => listener,
                Err(e) => {
                    warn!("{=str}: cannot listen: {}", name, e);
                    return;
                }
            };

            // The next client, accepted while the current one was served
            let mut next = None;
            loop {
                let (socket, peer) = match next.take() {
                    Some(accepted) => accepted,
                    None => match listener.accept().await {
                        Ok(accepted) => accepted,
                        Err(e) => {
                            warn!("{=str}: cannot accept: {}", name, e);
                            return;
                        }
                    },
                };
                let mut socket = OtSocket { socket, timeout };

                let (end, more) = if takeover {
                    // Without a socket to spare, the next client waits for this one to end
                    let incoming = async {
                        match listener.accept().await {
                            Ok(accepted) => accepted,
                            Err(_) => pending().await,
                        }
                    };
                    match select(session(&mut socket, peer.into()), incoming).await {
                        Either::First(ended) => ended,
                        Either::Second(accepted) => {
                            next = Some(accepted);
                            (End::Close, true)
                        }
                    }
                } else {
                    session(&mut socket, peer.into()).await
                };

                match end {
                    End::Close => {
                        let _ = with_timeout(timeout, socket.socket.close()).await;
                    }
                    End::Abort => {
                        let _ = socket.socket.abort();
                    }
                }

                if !more {
                    return;
                }
            }
        }
    }
}
