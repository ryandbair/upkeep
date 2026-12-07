//! The commissioning record: the device's discriminator, and the SPAKE2+ verifier of its
//! passcode, written once at the start of its FACTORY partition (`upkeep provision`). The passcode
//! itself is never on the device: only in the QR code and the manual pairing code.
//!
//! The record, [`LEN`] bytes:
//!
//! | offset | bytes | |
//! |---|---|---|
//! | 0 | 8 | [`MAGIC`] |
//! | 8 | 2 | discriminator (12 bits) |
//! | 10 | 1 | salt length (up to [`SALT_MAX`]) |
//! | 11 | 1 | 0 |
//! | 12 | 4 | PBKDF2 iteration count |
//! | 16 | 32 | salt, zero-padded |
//! | 48 | 97 | verifier: `w0`, then `L` |
//! | 145 | 3 | 0 |
//! | 148 | 8 | [`MAGIC`] again: the record was written whole |

/// The first and last bytes of a record.
pub const MAGIC: [u8; 8] = *b"UPKCOMM1";

/// The bytes of a record (a multiple of 4, as flash reads want).
pub const LEN: usize = END + MAGIC.len();

/// The longest salt.
pub const SALT_MAX: usize = 32;

/// The bytes of a verifier: `w0` (32), then `L` (65, uncompressed).
pub const VERIFIER_LEN: usize = 97;

const SALT: usize = 16;
const VERIFIER: usize = SALT + SALT_MAX;
const END: usize = 148;

const _: () = assert!(VERIFIER + VERIFIER_LEN <= END);

/// A commissioning record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    /// 12 bits.
    pub discriminator: u16,
    /// The PBKDF2 iteration count of the verifier.
    pub iterations: u32,
    /// Up to [`SALT_MAX`] bytes.
    pub salt: &'a [u8],
    pub verifier: &'a [u8; VERIFIER_LEN],
}

impl Record<'_> {
    /// The record. Panics on a salt longer than [`SALT_MAX`] or a discriminator over 12 bits.
    pub fn encode(&self) -> [u8; LEN] {
        assert!(self.salt.len() <= SALT_MAX && self.discriminator <= 0xfff);

        let mut bytes = [0; LEN];
        bytes[..MAGIC.len()].copy_from_slice(&MAGIC);
        bytes[8..10].copy_from_slice(&self.discriminator.to_le_bytes());
        bytes[10] = self.salt.len() as u8;
        bytes[12..16].copy_from_slice(&self.iterations.to_le_bytes());
        bytes[SALT..SALT + self.salt.len()].copy_from_slice(self.salt);
        bytes[VERIFIER..VERIFIER + VERIFIER_LEN].copy_from_slice(self.verifier);
        bytes[END..].copy_from_slice(&MAGIC);
        bytes
    }
}

impl<'a> Record<'a> {
    /// The record in `bytes`, or `None` if there is none (not provisioned), or it is damaged.
    pub fn decode(bytes: &'a [u8; LEN]) -> Option<Self> {
        if bytes[..MAGIC.len()] != MAGIC || bytes[END..] != MAGIC {
            return None;
        }

        let discriminator = u16::from_le_bytes([bytes[8], bytes[9]]);
        let salt_len = usize::from(bytes[10]);
        if discriminator > 0xfff || salt_len > SALT_MAX {
            return None;
        }

        Some(Self {
            discriminator,
            iterations: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            salt: &bytes[SALT..SALT + salt_len],
            verifier: bytes[VERIFIER..VERIFIER + VERIFIER_LEN].try_into().unwrap(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let record = Record {
            discriminator: 0xabc,
            iterations: 10_000,
            salt: &[7; 32],
            verifier: &[9; VERIFIER_LEN],
        };
        let bytes = record.encode();

        assert_eq!(LEN % 4, 0);
        assert_eq!(&bytes[..8], b"UPKCOMM1");
        assert_eq!(&bytes[8..12], &[0xbc, 0x0a, 32, 0]);
        assert_eq!(&bytes[12..16], &10_000u32.to_le_bytes());
        assert_eq!(&bytes[16..48], &[7; 32]);
        assert_eq!(&bytes[48..145], &[9; 97]);
        assert_eq!(&bytes[145..148], &[0; 3]);
        assert_eq!(&bytes[148..], b"UPKCOMM1");
        assert_eq!(Record::decode(&bytes), Some(record));
    }

    #[test]
    fn short_salt_round_trip() {
        let record = Record {
            discriminator: 3840,
            iterations: 1000,
            salt: b"SPAKE2P Key Salt",
            verifier: &[1; VERIFIER_LEN],
        };
        let bytes = record.encode();
        assert_eq!(Record::decode(&bytes), Some(record));
    }

    #[test]
    fn torn_or_damaged_records() {
        let bytes = Record {
            discriminator: 1,
            iterations: 1000,
            salt: &[0; 16],
            verifier: &[0; VERIFIER_LEN],
        }
        .encode();

        // Erased flash, or a write that stopped before the end
        assert_eq!(Record::decode(&[0xff; LEN]), None);
        let mut torn = bytes;
        torn[END..].fill(0xff);
        assert_eq!(Record::decode(&torn), None);

        let mut discriminator = bytes;
        discriminator[9] = 0x10;
        assert_eq!(Record::decode(&discriminator), None);

        let mut salt = bytes;
        salt[10] = 33;
        assert_eq!(Record::decode(&salt), None);
    }
}
