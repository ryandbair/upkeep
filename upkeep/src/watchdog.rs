//! What brings a stuck device back by itself: the chip's watchdog, kept fed for as long as the
//! executor runs, so a firmware that hangs restarts; and the trial of a new firmware
//! ([`update::TRIAL_TIMEOUT`]), which restarts it if it does not confirm itself in time, for the
//! previous one to come back.
//!
//! The watchdog is the board's (on the ESP32 chips, [`esp::Watchdog`](crate::esp::Watchdog) is
//! one): [`run`] feeds it, in a task of its own on the executor of the Matter stack, spawned
//! first thing.

use embassy_futures::select::{Either, select};
use embassy_time::{Duration, Timer};

use crate::update;

/// Feed the watchdog (`feed`) every quarter of its `timeout`, and run the trial of a new
/// firmware: [`update::trial`].
pub async fn run(timeout: Duration, mut feed: impl FnMut()) -> ! {
    let mut trial = core::pin::pin!(update::trial());
    loop {
        if let Either::Second(never) = select(Timer::after(timeout / 4), trial.as_mut()).await {
            match never {}
        }
        feed();
    }
}
