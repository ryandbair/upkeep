//! The commissioning data of the device, written once when it is first flashed (`upkeep
//! provision`): its discriminator, and the SPAKE2+ verifier of its passcode, which is all the
//! device needs to check commissioners with. The passcode itself is never on the device: only in
//! the QR code and the manual pairing code that `upkeep provision` hands out.
//!
//! The record is that of [`upkeep_wire::commissioning`], at the start of its own flash partition.

use embedded_storage_async::nor_flash::ReadNorFlash;
use rs_matter_embassy::matter::pairing::{
    DevCommData, SPAKE2P_VERIFIER_SALT_LEN, SPAKE2P_VERIFIER_STR_LEN, VerifierCommData,
};
use upkeep_wire::commissioning::{SALT_MAX, VERIFIER_LEN};

pub use upkeep_wire::commissioning::LEN as RECORD_LEN;

const _: () = assert!(SALT_MAX == SPAKE2P_VERIFIER_SALT_LEN);
const _: () = assert!(VERIFIER_LEN == SPAKE2P_VERIFIER_STR_LEN);

/// A record, as read from flash; [`read`] hands out commissioning data borrowed from it.
pub type Record = [u8; RECORD_LEN];

/// Read the record at the start of `partition` into `record`: the commissioning data, or `None`
/// if the device was not provisioned (or the record is damaged).
pub async fn read<'a, F: ReadNorFlash>(
    partition: &mut F,
    record: &'a mut Record,
) -> Option<DevCommData<'a>> {
    partition.read(0, record).await.ok()?;
    let record = upkeep_wire::commissioning::Record::decode(record)?;

    // Checks the lengths and the iteration count
    VerifierCommData::new(
        record.discriminator,
        record.verifier,
        record.salt,
        record.iterations,
    )
    .ok()
    .map(DevCommData::Verifier)
}
