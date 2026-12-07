//! Upkeep of an Embassy + rs-matter device over the network, next to Matter:
//!
//! - [`logger`]: the `defmt` logger, to RTT (a debug probe) and to a TCP stream (`upkeep log`).
//! - [`update`]: firmware updates, signed, over TCP (`upkeep update`), into the slots of the
//!   bootloader (embassy-boot, or the OTA slots of ESP-IDF's), which run on trial and roll back
//!   if they do not confirm themselves.
//! - [`crash`]: a panic or a fault restarts the device, and the next boot logs what it was.
//! - [`factory_reset`]: erase the Matter state when a button is held.
//! - [`capture`]: a spy on the buses the firmware drives, streamed live (`upkeep capture`).
//! - [`commissioning`]: the device's own pairing code (its verifier), provisioned once
//!   (`upkeep provision`).
//! - [`diagnostics`]: what controllers show of the node: boot reason, reboot count, operational
//!   hours, a current Wi-Fi RSSI.
//! - [`services`]: the user task of the Matter stack that serves the log, the updates and the
//!   capture, over [`net`]: `embassy-net`, or OpenThread.
//!
//! What is left to the firmware is its board: the watchdog, the flash, the buttons. See the
//! `fujitsu-matter` firmwares for examples.
//!
//! The platform is a feature: `cortex-m` (RP2350) or `esp` (ESP32 chips, with esp-hal; the
//! firmware picks the chip); the bootloader for updates another: `embassy-boot`, or with `esp`
//! the ESP-IDF one; and `openthread` serves over Thread.
#![no_std]

// Registers the SHA-512 and Ed25519 drivers of `embassy-crypto`, which check updates; a crate
// is only linked when something names it
use embassy_crypto_rustcrypto as _;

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
