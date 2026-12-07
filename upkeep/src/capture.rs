//! Bus capture: a spy on the serial buses that the firmware drives, streamed over TCP [`PORT`]
//! (`upkeep capture`), for watching their traffic live, or saving it for offline analysis.
//!
//! The firmware calls [`record`] for every character it receives (errors and idle gaps
//! included) and every character it sends, on its channels (1 to 32, e.g. one per bus). This is
//! below any framing, so frames of unknown types or lengths, or garbled ones, show as they were.
//! Recording costs nothing until a client subscribes to the channel.
//!
//! A client can also ask for its channels to be **passive** ([`passive`]): the firmware is then
//! expected not to transmit on them, so that the capture shows the other devices alone. Passive
//! ends with the connection.
//!
//! The protocol: the client sends its subscription, 8 bytes, at any time: the channel mask and
//! the passive mask (u32, little-endian, bit n - 1 for channel n). The device sends records of
//! [`RECORD_LEN`] bytes: the time (µs since boot, u64), the channel (u8), the kind (u8, see
//! [`Event`]) and the data (u16), little-endian. One client at a time: a new one takes over, and
//! the device closes the connection of the old one cleanly (it closes it with an RST on errors).

use core::cell::UnsafeCell;
use core::future::poll_fn;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::Poll;

use defmt::{info, warn};
use embassy_futures::select::{Either3, select3};
use embassy_net::Stack;
use embassy_net::tcp::{TcpListener, TcpSocket};
use embassy_sync::waitqueue::AtomicWaker;
use embassy_time::{Duration, Instant};

/// The TCP port of the capture stream.
pub const PORT: u16 = 19023;

/// The bytes of a record on the wire.
pub const RECORD_LEN: usize = 12;

/// How many records are kept while the client is slow; more are counted as lost.
const RECORDS: usize = 512;

/// What happened on a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The line went idle (the receiver's idle-gap detection).
    Gap,
    /// A character was received.
    Rx(u8),
    /// A character was received with a framing error (a low stop bit); the raw bits.
    Framing(u16),
    /// A character was received with a parity error; the raw bits.
    Parity(u16),
    /// A character was queued for sending (it goes out within a few character times). It also
    /// comes back as received, if the line echoes it.
    Tx(u8),
    /// Records lost while the client was too slow: how many (internal to the stream).
    Lost(u16),
}

impl Event {
    const fn kind_and_data(self) -> (u8, u16) {
        match self {
            Self::Gap => (0, 0),
            Self::Rx(byte) => (1, byte as u16),
            Self::Framing(raw) => (2, raw),
            Self::Parity(raw) => (3, raw),
            Self::Tx(byte) => (4, byte as u16),
            Self::Lost(count) => (5, count),
        }
    }
}

/// The channels a client subscribed to.
static SUBSCRIBED: AtomicU32 = AtomicU32::new(0);

/// The channels a client wants passive.
static PASSIVE: AtomicU32 = AtomicU32::new(0);

static WAKER: AtomicWaker = AtomicWaker::new();

fn bit(channel: u8) -> u32 {
    1u32.checked_shl(u32::from(channel).wrapping_sub(1))
        .unwrap_or(0)
}

/// Record `event` on `channel` (1 to 32), if a client is watching it.
pub fn record(channel: u8, event: Event) {
    if SUBSCRIBED.load(Ordering::Relaxed) & bit(channel) == 0 {
        return;
    }

    let (kind, data) = event.kind_and_data();
    let mut record = [0; RECORD_LEN];
    record[..8].copy_from_slice(&Instant::now().as_micros().to_le_bytes());
    record[8] = channel;
    record[9] = kind;
    record[10..].copy_from_slice(&data.to_le_bytes());

    with_records(|records| records.push(record));
    WAKER.wake();
}

/// Whether the client asked that the firmware not transmit on `channel`.
pub fn passive(channel: u8) -> bool {
    PASSIVE.load(Ordering::Relaxed) & bit(channel) != 0
}

/// Serve the capture on [`PORT`], to one client at a time.
pub async fn serve(stack: Stack<'_>, rx: &mut [u8], tx: &mut [u8]) {
    let Ok(mut listener) = TcpListener::new(stack) else {
        warn!("capture: no TCP listener left");
        return;
    };
    if let Err(e) = listener.listen(PORT) {
        warn!("capture: cannot listen: {}", e);
        return;
    }

    loop {
        let Ok(token) = listener.accept().await else {
            return;
        };
        let Ok(mut socket) = TcpSocket::new(stack, &mut *rx, &mut *tx) else {
            warn!("capture: no TCP socket left");
            return;
        };
        socket.set_timeout(Some(Duration::from_secs(30)));
        if socket.accept(token).await.is_err() {
            continue;
        }

        let mut subscription = [0; 8];
        let mut received = 0;
        let mut taken_over = false;
        loop {
            let event = select3(
                poll_fn(|cx| {
                    with_records(|records| {
                        if records.len > 0 {
                            Poll::Ready(())
                        } else {
                            WAKER.register(cx.waker());
                            Poll::Pending
                        }
                    })
                }),
                // Subscriptions; the end of the connection
                socket.read(&mut subscription[received..]),
                listener.wait_accept_ready(),
            )
            .await;

            match event {
                Either3::First(()) => {
                    let sent = socket
                        .write_with(|buf| (with_records(|records| records.pop(buf)), ()))
                        .await;
                    if sent.is_err() {
                        break;
                    }
                }
                Either3::Second(Ok(n)) if n > 0 => {
                    received += n;
                    if received == subscription.len() {
                        received = 0;
                        let [c0, c1, c2, c3, p0, p1, p2, p3] = subscription;
                        let channels = u32::from_le_bytes([c0, c1, c2, c3]);
                        let passive = u32::from_le_bytes([p0, p1, p2, p3]) & channels;
                        info!(
                            "capture: {} watches channels {=u32:#x} (passive {=u32:#x})",
                            socket.remote_addr(),
                            channels,
                            passive
                        );
                        SUBSCRIBED.store(channels, Ordering::Relaxed);
                        PASSIVE.store(passive, Ordering::Relaxed);
                    }
                }
                // Closed, or failed
                Either3::Second(_) => break,
                Either3::Third(()) => {
                    taken_over = true;
                    break;
                }
            }
        }

        // Nobody watches: stop recording, and let the firmware transmit again
        SUBSCRIBED.store(0, Ordering::Relaxed);
        PASSIVE.store(0, Ordering::Relaxed);
        with_records(Records::clear);
        info!("capture: client gone");

        if taken_over {
            socket.close();
        } else {
            socket.abort();
        }
        let _ = socket.flush().await;
    }
}

/// The records not sent yet, oldest first: whole records, in a ring of bytes.
struct Records {
    buf: [u8; RECORDS * RECORD_LEN],
    /// The oldest byte.
    start: usize,
    len: usize,
    lost: u16,
}

impl Records {
    fn push(&mut self, record: [u8; RECORD_LEN]) {
        let room = |records: &Self, n: usize| records.buf.len() - records.len >= n * RECORD_LEN;
        if self.lost > 0 && room(self, 2) {
            let (kind, data) = Event::Lost(self.lost).kind_and_data();
            let mut lost = record;
            lost[8] = 0;
            lost[9] = kind;
            lost[10..].copy_from_slice(&data.to_le_bytes());
            self.put(lost);
            self.lost = 0;
        }
        if room(self, 1) {
            self.put(record);
        } else {
            self.lost = self.lost.saturating_add(1);
        }
    }

    fn put(&mut self, record: [u8; RECORD_LEN]) {
        // Records never straddle the end: the buffer holds a whole number of them
        let at = (self.start + self.len) % self.buf.len();
        self.buf[at..at + RECORD_LEN].copy_from_slice(&record);
        self.len += RECORD_LEN;
    }

    /// Move whole records to `out`, up to the end of the buffer; returns how many bytes.
    fn pop(&mut self, out: &mut [u8]) -> usize {
        let len = self
            .len
            .min(self.buf.len() - self.start)
            .min(out.len() / RECORD_LEN * RECORD_LEN);
        out[..len].copy_from_slice(&self.buf[self.start..self.start + len]);
        self.start = (self.start + len) % self.buf.len();
        self.len -= len;

        len
    }

    fn clear(&mut self) {
        self.start = 0;
        self.len = 0;
        self.lost = 0;
    }
}

struct Shared(UnsafeCell<Records>);

// SAFETY: only accessed in critical sections
unsafe impl Sync for Shared {}

static RECORDS_RING: Shared = Shared(UnsafeCell::new(Records {
    buf: [0; RECORDS * RECORD_LEN],
    start: 0,
    len: 0,
    lost: 0,
}));

fn with_records<R>(f: impl FnOnce(&mut Records) -> R) -> R {
    critical_section::with(|_| {
        // SAFETY: in a critical section
        f(unsafe { &mut *RECORDS_RING.0.get() })
    })
}
