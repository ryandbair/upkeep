//! Factory reset: when a button is held for [`HOLD`] while the device runs, erase the Matter
//! state (fabrics, Wi-Fi credentials) and restart, uncommissioned.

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
/// `held` is polled every 200 ms. It is the firmware's to decide what counts: e.g. a jumper that
/// was closed at boot should not, until it has been opened, or a jumper left on would erase the
/// device at every power cut.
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
