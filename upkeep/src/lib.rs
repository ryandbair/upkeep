//! Upkeep of an Embassy + rs-matter device over the network, next to Matter:
//!
//! - [`logger`]: the `defmt` logger, to RTT (a debug probe) and to a TCP stream (`upkeep log`).
//! - [`update`]: firmware updates, signed, over TCP (`upkeep update`), swapped in by an
//!   embassy-boot bootloader, which rolls them back if they do not confirm themselves.
//! - [`crash`]: a panic or a hard fault restarts the device, and the next boot logs what it was.
//! - [`factory_reset`]: erase the Matter state when a button is held.
//! - [`capture`]: a spy on the buses the firmware drives, streamed live (`upkeep capture`).
//! - [`commissioning`]: the device's own pairing code (its verifier), provisioned once
//!   (`upkeep provision`).
//! - [`diagnostics`]: what controllers show of the node: boot reason, reboot count, operational
//!   hours, a current Wi-Fi RSSI.
//! - [`services`]: the user task of the Matter stack that serves the log, the updates and the
//!   capture.
//!
//! What is left to the firmware is its board: the watchdog, the flash, the buttons. See the
//! `fujitsu-matter` firmware for an example.
#![no_std]

// Registers the SHA-512 and Ed25519 drivers of `embassy-crypto`, which check updates; a crate
// is only linked when something names it
use embassy_crypto_rustcrypto as _;

pub mod capture;
pub mod commissioning;
pub mod crash;
pub mod diagnostics;
pub mod factory_reset;
pub mod logger;
pub mod services;
pub mod update;

#[cfg(not(feature = "cortex-m"))]
compile_error!("upkeep needs a platform feature: `cortex-m` (the only one yet)");

/// Restart the device.
#[cfg(feature = "cortex-m")]
pub fn restart() -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}
