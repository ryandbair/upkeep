//! The log: `defmt` frames go to RTT, for a debug probe, and into a ring buffer, which a TCP
//! client on [`PORT`] streams (`fujictl log`).
//!
//! The ring buffer keeps the latest [`RING_SIZE`] bytes of frames, dropping the oldest whole
//! frames to make room, so a client that connects late still gets the recent history (the boot,
//! a crash report). Frames are rzCOBS encoded and end with a zero byte, which is how the oldest
//! frame is found.

use core::cell::UnsafeCell;
use core::future::poll_fn;
use core::task::Poll;

use critical_section::RestoreState;
use defmt::{info, warn};
use embassy_futures::select::{Either3, select3};
use embassy_net::Stack;
use embassy_net::tcp::{TcpListener, TcpSocket};
use embassy_sync::waitqueue::AtomicWaker;
use embassy_time::Duration;
use rtt_target::{ChannelMode, UpChannel, rtt_init};

/// The TCP port of the log stream: that of `defmt-print tcp`, which can read it as well.
pub const PORT: u16 = 19021;

const RING_SIZE: usize = 16 * 1024;

/// The RTT buffer: what the probe has not read yet. Frames that do not fit are dropped.
const RTT_SIZE: usize = 2048;

/// Set up RTT, for a debug probe. Frames logged before are only in the ring buffer.
pub fn init() {
    let channels = rtt_init! {
        up: {
            0: {
                size: RTT_SIZE,
                mode: ChannelMode::NoBlockSkip,
                // What probe-rs looks for to decode the channel with defmt
                name: "defmt"
            }
        }
    };
    critical_section::with(|_| {
        // SAFETY: in a critical section
        unsafe { (*SINKS.0.get()).rtt = Some(channels.up.0) }
    });
}

/// Serve the log on [`PORT`], to one client at a time.
pub async fn serve(stack: Stack<'_>, rx: &mut [u8], tx: &mut [u8]) {
    let Ok(mut listener) = TcpListener::new(stack) else {
        warn!("log: no TCP listener left");
        return;
    };
    if let Err(e) = listener.listen(PORT) {
        warn!("log: cannot listen: {}", e);
        return;
    }

    loop {
        let Ok(token) = listener.accept().await else {
            return;
        };
        let Ok(mut socket) = TcpSocket::new(stack, &mut *rx, &mut *tx) else {
            warn!("log: no TCP socket left");
            return;
        };
        // A client that is gone without a word shows when a write times out, or when another
        // client comes
        socket.set_timeout(Some(Duration::from_secs(30)));
        if socket.accept(token).await.is_err() {
            continue;
        }

        with_ring(Ring::align);
        info!("log: client {} connected", socket.remote_addr());
        crate::crash::log_status();

        // Whether a newer client took over: the current one is told so with a clean close
        let mut taken_over = false;
        loop {
            // Wait for something to send, or for the client to go
            let mut byte = [0];
            let event = select3(
                poll_fn(|cx| {
                    with_ring(|ring| {
                        if ring.len() > 0 {
                            Poll::Ready(())
                        } else {
                            WAKER.register(cx.waker());
                            Poll::Pending
                        }
                    })
                }),
                // Clients send nothing: this is the client closing the connection
                socket.read(&mut byte),
                // The newest client gets the log
                listener.wait_accept_ready(),
            )
            .await;
            match event {
                Either3::First(()) => {}
                Either3::Second(_) => break,
                Either3::Third(()) => {
                    taken_over = true;
                    break;
                }
            }

            // Move it straight to the socket's buffer
            let sent = socket
                .write_with(|buf| (with_ring(|ring| ring.pop(buf)), ()))
                .await;
            if sent.is_err() {
                break;
            }
        }

        if taken_over {
            socket.close();
        } else {
            socket.abort();
        }
        let _ = socket.flush().await;
    }
}

fn with_ring<R>(f: impl FnOnce(&mut Ring) -> R) -> R {
    critical_section::with(|_| {
        // SAFETY: in a critical section, which the logger holds while it writes to the sinks
        f(unsafe { &mut (*SINKS.0.get()).ring })
    })
}

/// Wakes the log server when there is something to send.
static WAKER: AtomicWaker = AtomicWaker::new();

/// The latest log frames, oldest first.
struct Ring {
    buf: [u8; RING_SIZE],
    /// Where the next byte goes: counts every byte ever pushed (wrapping).
    head: usize,
    /// The oldest byte: counts every byte ever popped or dropped (wrapping).
    tail: usize,
    /// Whether the oldest byte is in the middle of a frame, whose start a client got.
    partial: bool,
}

impl Ring {
    const fn new() -> Self {
        Self {
            buf: [0; RING_SIZE],
            head: 0,
            tail: 0,
            partial: false,
        }
    }

    fn len(&self) -> usize {
        self.head.wrapping_sub(self.tail)
    }

    fn push(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.len() == RING_SIZE {
                self.drop_frame();
            }
            self.buf[self.head % RING_SIZE] = byte;
            self.head = self.head.wrapping_add(1);
        }
    }

    /// Drop the bytes up to the end of the oldest frame.
    fn drop_frame(&mut self) {
        while self.len() > 0 {
            let byte = self.buf[self.tail % RING_SIZE];
            self.tail = self.tail.wrapping_add(1);
            if byte == 0 {
                break;
            }
        }
        self.partial = false;
    }

    /// Start at a frame: drop the rest of one that a previous client only got the start of.
    fn align(&mut self) {
        if self.partial {
            self.drop_frame();
        }
    }

    /// Move the oldest bytes to `out`; returns how many.
    fn pop(&mut self, out: &mut [u8]) -> usize {
        let start = self.tail % RING_SIZE;
        // Up to the end of the buffer: the rest comes with the next call
        let len = self.len().min(out.len()).min(RING_SIZE - start);
        if len > 0 {
            out[..len].copy_from_slice(&self.buf[start..start + len]);
            self.tail = self.tail.wrapping_add(len);
            self.partial = out[len - 1] != 0;
        }

        len
    }
}

/// A static only accessed in critical sections.
struct Shared<T>(UnsafeCell<T>);

// SAFETY: only accessed in critical sections
unsafe impl<T> Sync for Shared<T> {}

/// The state of the logger, from `acquire` to `release`.
struct Frame {
    encoder: defmt::Encoder,
    /// The critical section the logger is in.
    restore: RestoreState,
    taken: bool,
}

/// Where the encoded frames go.
struct Sinks {
    rtt: Option<UpChannel>,
    ring: Ring,
}

static FRAME: Shared<Frame> = Shared(UnsafeCell::new(Frame {
    encoder: defmt::Encoder::new(),
    restore: RestoreState::invalid(),
    taken: false,
}));

static SINKS: Shared<Sinks> = Shared(UnsafeCell::new(Sinks {
    rtt: None,
    ring: Ring::new(),
}));

/// Whether a frame is being logged: a panic in the logger must not log.
pub fn in_logger() -> bool {
    // SAFETY: in a critical section
    critical_section::with(|_| unsafe { (*FRAME.0.get()).taken })
}

#[defmt::global_logger]
struct Logger;

// SAFETY: frames are written in a critical section, from `acquire` to `release`, so they are
// never interleaved
unsafe impl defmt::Logger for Logger {
    fn acquire() {
        // SAFETY: released in `release`
        let restore = unsafe { critical_section::acquire() };
        // SAFETY: in the critical section
        let frame = unsafe { &mut *FRAME.0.get() };
        if frame.taken {
            panic!("defmt logger taken reentrantly")
        }
        frame.taken = true;
        frame.restore = restore;
        frame.encoder.start_frame(write);
    }

    unsafe fn flush() {}

    unsafe fn release() {
        // SAFETY: still in the critical section of `acquire`
        let frame = unsafe { &mut *FRAME.0.get() };
        frame.encoder.end_frame(write);
        frame.taken = false;
        WAKER.wake();
        // SAFETY: the critical section of `acquire`
        unsafe { critical_section::release(frame.restore) }
    }

    unsafe fn write(bytes: &[u8]) {
        // SAFETY: in the critical section of `acquire`
        unsafe { (*FRAME.0.get()).encoder.write(bytes, write) }
    }
}

/// Write encoded bytes to the sinks: called by the encoder, in the logger's critical section.
fn write(bytes: &[u8]) {
    // SAFETY: in a critical section
    let sinks = unsafe { &mut *SINKS.0.get() };
    if let Some(rtt) = &mut sinks.rtt {
        rtt.write(bytes);
    }
    sinks.ring.push(bytes);
}
