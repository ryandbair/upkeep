//! Factory reset: when a button (or a jumper) is held for [`HOLD`] while the device runs, erase
//! the Matter state (fabrics, Wi-Fi credentials) and restart, uncommissioned.

use defmt::{info, warn};
use embassy_futures::yield_now;
use embassy_time::{Duration, Instant, Timer};
use embedded_storage_async::nor_flash::NorFlash;

/// How long to hold.
pub const HOLD: Duration = Duration::from_secs(10);

/// How often to look at the button.
const POLL: Duration = Duration::from_millis(200);

/// Erase `store` and restart once `held` has said so for [`HOLD`].
///
/// `held` is polled every 200 ms. It is the firmware's to decide what counts: a button, or a
/// [`Jumper`].
pub async fn run<S: NorFlash>(mut held: impl FnMut() -> bool, mut store: S) -> ! {
    let mut held_since: Option<Instant> = None;
    let mut announced = 0;
    loop {
        Timer::after(POLL).await;

        match (held_since, held()) {
            (None, true) => {
                held_since = Some(Instant::now());
                announced = HOLD.as_secs();
                warn!("factory reset in {} s, unless released", announced);
            }
            (None, false) => {}
            (Some(_), false) => {
                info!("factory reset: released, cancelled");
                held_since = None;
            }
            (Some(since), true) => {
                let elapsed = since.elapsed();
                if elapsed >= HOLD {
                    break;
                }
                let left = (HOLD - elapsed).as_secs() + 1;
                if left != announced {
                    announced = left;
                    info!("factory reset in {} s", left);
                }
            }
        }
    }

    // A sector at a time (erasing may stop the program), letting a watchdog be fed in between
    let sector = S::ERASE_SIZE as u32;
    let capacity = store.capacity() as u32;
    for start in (0..capacity).step_by(sector as usize) {
        if store.erase(start, start + sector).await.is_err() {
            warn!("factory reset: cannot erase at {}", start);
            break;
        }
        yield_now().await;
    }

    Timer::after_millis(100).await;
    crate::restart()
}

/// A jumper (or a button) to ground for the factory reset, which only counts once it has been
/// open: a jumper left closed would erase the device at every power cut.
pub struct Jumper<F> {
    closed: F,
    armed: bool,
}

impl<F: FnMut() -> bool> Jumper<F> {
    /// The jumper that `closed` reads, named `name` (its pin) in the log, which says so if it
    /// is closed now.
    pub fn new(name: &'static str, mut closed: F) -> Self {
        let armed = !closed();
        if !armed {
            warn!(
                "factory reset: the {=str} jumper is closed; it counts once it has been opened",
                name
            );
        }
        Self { closed, armed }
    }

    /// Whether it is held: closed, having been open since boot.
    pub fn held(&mut self) -> bool {
        let closed = (self.closed)();
        self.armed |= !closed;
        self.armed && closed
    }
}
