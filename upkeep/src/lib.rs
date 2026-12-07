//! Upkeep of an Embassy + rs-matter device over the network, next to Matter:
//!
//! - [`logger`]: the `defmt` logger, to RTT (a debug probe) and to a TCP stream (`upkeep log`).
//! - [`update`]: firmware updates, signed, over TCP (`upkeep update`), into the slots of the
//!   bootloader (embassy-boot, or the OTA slots of ESP-IDF's), which run on trial and roll back
//!   if they do not confirm themselves.
//! - [`crash`]: a panic or a fault restarts the device, and the next boot logs what it was.
//! - [`factory_reset`]: erase the Matter state when a button is held.
//! - [`capture`] (the `capture` feature): a spy on the buses the firmware drives, streamed live
//!   (`upkeep capture`).
//! - [`commissioning`]: the device's own pairing code (its verifier), provisioned once
//!   (`upkeep provision`).
//! - [`diagnostics`]: what controllers show of the node: boot reason, reboot count, operational
//!   hours, a current Wi-Fi RSSI.
//! - [`services`]: the user task of the Matter stack that serves the log, the updates and the
//!   capture, over [`net`]: `embassy-net`, or OpenThread.
//!
//! What is left to the firmware is its board: the watchdog, the flash, the buttons; and saying
//! what it is, once, with [`device!`]. The `templates` of this repository have the linker
//! scripts, partition tables and bootloader that go with each [`Board`].
//!
//! The platform is a feature: `cortex-m` (RP2350) or `esp` (ESP32 chips, with esp-hal; the
//! firmware picks the chip); the bootloader for updates another: `embassy-boot`, or with `esp`
//! the ESP-IDF one; `openthread` serves over Thread; `capture` serves the bus capture.
//!
//! The wire formats are those of [`upkeep_wire`] ([`wire`]), which the host tool shares.
#![no_std]

// Registers the SHA-512 and Ed25519 drivers of `embassy-crypto`, which check updates; a crate
// is only linked when something names it
use embassy_crypto_rustcrypto as _;

pub use upkeep_wire as wire;
pub use upkeep_wire::device::Board;

#[cfg(feature = "capture")]
pub mod capture;
pub mod commissioning;
pub mod crash;
pub mod diagnostics;
#[cfg(feature = "esp")]
pub mod esp;
pub mod factory_reset;
pub mod logger;
pub mod net;
pub mod services;
pub mod update;

#[cfg(not(any(feature = "cortex-m", feature = "esp")))]
compile_error!("upkeep needs a platform feature: `cortex-m` or `esp`");

#[cfg(all(feature = "cortex-m", feature = "esp"))]
compile_error!("upkeep takes one platform feature: `cortex-m` or `esp`");

/// Say what the firmware is: its [`Board`], and the Matter vendor and product IDs it introduces
/// itself with (constants: `BasicInfoConfig`'s `vid` and `pid`, say). Once, in the firmware
/// crate:
///
/// ```ignore
/// upkeep::device!(upkeep::Board::RP2350, DEV_DET.vid, DEV_DET.pid);
/// ```
///
/// It defines the descriptor of [`upkeep_wire::device`]: the host tool reads it from the ELF,
/// and the device sends it to the clients of its services. A firmware without it does not link
/// (`undefined symbol: UPKEEP_DEVICE`).
#[macro_export]
macro_rules! device {
    ($board:expr, $vid:expr, $pid:expr $(,)?) => {
        #[unsafe(no_mangle)]
        #[used]
        static UPKEEP_DEVICE: [u8; $crate::wire::device::LEN] =
            $crate::wire::device::Descriptor::new($board, $vid, $pid).encode();
    };
}

/// The firmware's descriptor ([`device!`]): what the services send first.
pub(crate) fn descriptor() -> &'static [u8; wire::device::LEN] {
    unsafe extern "C" {
        static UPKEEP_DEVICE: [u8; wire::device::LEN];
    }
    // SAFETY: an immutable static of the firmware, of this type (`device!`)
    unsafe { &UPKEEP_DEVICE }
}

/// Restart the device.
#[cfg(feature = "cortex-m")]
pub fn restart() -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}

/// Restart the device.
#[cfg(feature = "esp")]
pub fn restart() -> ! {
    esp::restart()
}
