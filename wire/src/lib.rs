//! The wire formats of upkeep: what the firmware (the `upkeep` crate) and the host tool
//! (`upkeep-cli`) exchange, defined once for both.
//!
//! - [`device`]: what a firmware says of itself (its board, its product, its Matter vendor and
//!   product IDs), in its ELF and first thing on every connection to the update and capture
//!   services.
//! - [`update`]: a signed firmware image, sent to the update service, compressed, whole or as a
//!   delta against the image the device runs.
//! - [`capture`]: the records of the bus capture service, and the queue that holds them on the
//!   device.
//! - [`commissioning`]: the record of the device's own pairing code, in its FACTORY partition.
//! - [`log`]: the log service, a stream of `defmt` frames.
//!
//! All integers are little-endian.
#![no_std]

pub mod capture;
pub mod commissioning;
pub mod device;
pub mod log;
pub mod update;

/// The version of the protocols of the update and capture services, which the device sends in
/// its [`device::Descriptor`] when a client connects. It changes whenever either protocol does;
/// a client speaks the versions it knows, and tells the user to update it on newer ones.
///
/// - 1: the first.
/// - 2: the descriptor has the [`device::Product`] key; the update service sends the capacity of
///   the update slot after it.
/// - 3: the update service sends what the device runs ([`update::Running`]) after the capacity,
///   and takes the image compressed, whole or as a delta against that ([`update::Header`]).
pub const VERSION: u16 = 3;
