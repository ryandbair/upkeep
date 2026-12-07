//! The commissioning data of the device, written once when it is first flashed (`upkeep
//! provision`): its discriminator, and the SPAKE2+ verifier of its passcode, which is all the
//! device needs to check commissioners with. The passcode itself is never on the device: only in
//! the QR code and the manual pairing code that `upkeep provision` hands out.
//!
//! The record, little-endian, at the start of its own flash partition:
//!
//! | offset | bytes | |
//! |---|---|---|
//! | 0 | 8 | [`MAGIC`] |
//! | 8 | 2 | discriminator (12 bits) |
//! | 10 | 1 | salt length (16 to 32) |
//! | 11 | 1 | 0 |
//! | 12 | 4 | PBKDF2 iteration count (1,000 to 100,000) |
//! | 16 | 32 | salt, zero-padded |
//! | 48 | 97 | verifier: `w0`, then `L` |
//! | 145 | 3 | 0 |
//! | 148 | 8 | [`MAGIC`] again: the record was written whole |

use embedded_storage_async::nor_flash::ReadNorFlash;
use rs_matter_embassy::matter::pairing::{
    DevCommData, SPAKE2P_VERIFIER_SALT_LEN, SPAKE2P_VERIFIER_STR_LEN, VerifierCommData,
};

/// The first and last bytes of a record.
pub const MAGIC: [u8; 8] = *b"UPKCOMM1";

const SALT: usize = 16;
const VERIFIER: usize = SALT + SPAKE2P_VERIFIER_SALT_LEN;
const END: usize = 148;

/// Bytes of a record (a multiple of 4, as flash reads want).
pub const RECORD_LEN: usize = END + MAGIC.len();

const _: () = assert!(VERIFIER + SPAKE2P_VERIFIER_STR_LEN <= END);

/// A record, as read from flash; [`read`] hands out commissioning data borrowed from it.
pub type Record = [u8; RECORD_LEN];

/// Read the record at the start of `partition` into `record`: the commissioning data, or `None`
/// if the device was not provisioned (or the record is damaged).
pub async fn read<'a, F: ReadNorFlash>(
    partition: &mut F,
    record: &'a mut Record,
) -> Option<DevCommData<'a>> {
    partition.read(0, record).await.ok()?;
    let record: &'a Record = record;

    if record[..MAGIC.len()] != MAGIC || record[END..] != MAGIC {
        return None;
    }

    let discriminator = u16::from_le_bytes([record[8], record[9]]);
    let salt_len = usize::from(record[10]);
    let iterations = u32::from_le_bytes([record[12], record[13], record[14], record[15]]);
    if discriminator > 0xfff || salt_len > SPAKE2P_VERIFIER_SALT_LEN {
        return None;
    }

    // Checks the lengths and the iteration count
    VerifierCommData::new(
        discriminator,
        &record[VERIFIER..VERIFIER + SPAKE2P_VERIFIER_STR_LEN],
        &record[SALT..SALT + salt_len],
        iterations,
    )
    .ok()
    .map(DevCommData::Verifier)
}
