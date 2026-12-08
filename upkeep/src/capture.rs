//! Bus capture: a spy on the buses that the firmware drives, streamed over TCP [`PORT`] (`upkeep
//! capture`), for watching their traffic live, or saving it for offline analysis. The protocol
//! and the records are those of [`upkeep_wire::capture`].
//!
//! The firmware calls [`record`] for what happens on its buses, on its channels (1 to 32, e.g.
//! one per bus), at the lowest level it sees: on a serial bus ([`SerialEvent`]) every character
//! it receives (errors, breaks and idle gaps included) and every character it sends; on a CAN bus
//! ([`CanEvent`]) every frame and error. This is below any framing, so frames of unknown types
//! or lengths, or garbled ones, show as they were. Recording costs nothing until a client
//! subscribes to the channel.
//!
//! A client can also ask for its channels to be **passive** ([`passive`]): the firmware is then
//! expected not to transmit on them, so that the capture shows the other devices alone. Passive
//! ends with the connection.

use core::cell::UnsafeCell;
use core::future::poll_fn;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::Poll;

use defmt::info;
use embassy_futures::select::{Either, select};
use embassy_sync::waitqueue::AtomicWaker;
use embassy_time::{Duration, Instant};
use embedded_io_async::{Read as _, Write as _};
use upkeep_wire::capture::{Queue, SUBSCRIPTION_LEN, Subscription};

use crate::net::{Buffers, End, Tcp};

pub use upkeep_wire::capture::{CanError, CanEvent, CanId, Event, PORT, SerialEvent};

/// The bytes of records kept while the client is slow; more are counted as lost.
const QUEUE_LEN: usize = 6 * 1024;

/// The channels a client subscribed to.
static SUBSCRIBED: AtomicU32 = AtomicU32::new(0);

/// The channels a client wants passive.
static PASSIVE: AtomicU32 = AtomicU32::new(0);

static WAKER: AtomicWaker = AtomicWaker::new();

/// Record `event` (a [`SerialEvent`], a [`CanEvent`]) on `channel` (1 to 32), if a client is
/// watching it.
pub fn record<'a>(channel: u8, event: impl Into<Event<'a>>) {
    if SUBSCRIBED.load(Ordering::Relaxed) & Subscription::bit(channel) == 0 {
        return;
    }

    let now = Instant::now().as_micros();
    with_queue(|queue| queue.push(now, channel, &event.into()));
    WAKER.wake();
}

/// Whether the client asked that the firmware not transmit on `channel`.
pub fn passive(channel: u8) -> bool {
    PASSIVE.load(Ordering::Relaxed) & Subscription::bit(channel) != 0
}

/// Serve the capture on [`PORT`], to one client at a time: a new one takes over.
pub async fn serve<T: Tcp>(tcp: &T, rx: &mut [u8], tx: &mut [u8]) {
    let timeout = Duration::from_secs(30);
    tcp.serve(
        "capture",
        PORT,
        timeout,
        true,
        Buffers { rx, tx },
        async |socket, peer| {
            // However the session ends: nobody watches, so stop recording, and let the firmware
            // transmit again
            let _unsubscribe = Unsubscribe;

            if socket.write_all(crate::descriptor()).await.is_err() {
                return (End::Abort, true);
            }

            let mut subscription = [0; SUBSCRIPTION_LEN];
            let mut received = 0;
            let mut chunk = [0; 512];
            loop {
                let ready = poll_fn(|cx| {
                    with_queue(|queue| {
                        if queue.is_empty() {
                            WAKER.register(cx.waker());
                            Poll::Pending
                        } else {
                            Poll::Ready(())
                        }
                    })
                });
                // Subscriptions; the end of the connection
                match select(ready, socket.read(&mut subscription[received..])).await {
                    Either::First(()) => {
                        let len = with_queue(|queue| queue.pop(&mut chunk));
                        if socket.write_all(&chunk[..len]).await.is_err() {
                            return (End::Abort, true);
                        }
                    }
                    Either::Second(Ok(n)) if n > 0 => {
                        received += n;
                        if received == subscription.len() {
                            received = 0;
                            let Subscription { channels, passive } =
                                Subscription::decode(&subscription);
                            info!(
                                "capture: {} watches channels {=u32:#x} (passive {=u32:#x})",
                                peer, channels, passive
                            );
                            SUBSCRIBED.store(channels, Ordering::Relaxed);
                            PASSIVE.store(passive, Ordering::Relaxed);
                        }
                    }
                    // Closed, or failed
                    Either::Second(_) => return (End::Abort, true),
                }
            }
        },
    )
    .await
}

/// Ends the subscription of a client when dropped.
struct Unsubscribe;

impl Drop for Unsubscribe {
    fn drop(&mut self) {
        SUBSCRIBED.store(0, Ordering::Relaxed);
        PASSIVE.store(0, Ordering::Relaxed);
        with_queue(Queue::clear);
        info!("capture: client gone");
    }
}

struct Shared(UnsafeCell<Queue<QUEUE_LEN>>);

// SAFETY: only accessed in critical sections
unsafe impl Sync for Shared {}

static QUEUE: Shared = Shared(UnsafeCell::new(Queue::new()));

fn with_queue<R>(f: impl FnOnce(&mut Queue<QUEUE_LEN>) -> R) -> R {
    critical_section::with(|_| {
        // SAFETY: in a critical section
        f(unsafe { &mut *QUEUE.0.get() })
    })
}
