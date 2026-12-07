//! The log service: the device streams `defmt` frames (rzCOBS encoded, each ending with a zero
//! byte), from the recent history on, to a client that sends nothing. No descriptor goes first,
//! so `defmt-print tcp` reads it too; the firmware's ELF decodes it.

/// The TCP port of the log service: that of `defmt-print tcp`.
pub const PORT: u16 = 19021;
