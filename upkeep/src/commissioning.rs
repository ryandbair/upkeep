//! The commissioning data of the device, written once when it is first flashed (`upkeep
//! provision`): its discriminator, and the SPAKE2+ verifier of its passcode, which is all the
//! device needs to check commissioners with. The passcode itself is never on the device: only in
//! the QR code and the manual pairing code that `upkeep provision` hands out.
//!
//! The record is that of [`upkeep_wire::commissioning`], at the start of its own flash partition.
//! A device that was not provisioned takes the Matter test passcode ([`load`]).

use defmt::{info, warn};
use embedded_storage_async::nor_flash::ReadNorFlash;
use rs_matter_embassy::matter::dm::devices::test::TEST_DEV_COMM;
use rs_matter_embassy::matter::pairing::{
    DevCommData, SPAKE2P_VERIFIER_SALT_LEN, SPAKE2P_VERIFIER_STR_LEN, VerifierCommData,
};
use upkeep_wire::commissioning::{SALT_MAX, VERIFIER_LEN};

pub use upkeep_wire::commissioning::LEN as RECORD_LEN;

const _: () = assert!(SALT_MAX == SPAKE2P_VERIFIER_SALT_LEN);
const _: () = assert!(VERIFIER_LEN == SPAKE2P_VERIFIER_STR_LEN);

/// A record, as read from flash; [`load`] hands out commissioning data borrowed from it.
pub type Record = [u8; RECORD_LEN];

/// The commissioning data of the device, from the record at the start of `partition` (read
/// into `record`). A device that was not provisioned (or whose record is damaged) takes the
/// Matter test passcode, 20202021, and says so in its log.
pub async fn load<'a, F: ReadNorFlash>(
    partition: &mut F,
    record: &'a mut Record,
) -> DevCommData<'a> {
    match read(partition, record).await {
        Some(dev_comm) => {
            info!("commissioning: discriminator {}", dev_comm.discriminator());
            dev_comm
        }
        None => {
            warn!(
                "commissioning: not provisioned (`upkeep provision`), so the test passcode \
                 20202021 commissions this device"
            );
            TEST_DEV_COMM
        }
    }
}

/// The commissioning data of the record at the start of `partition`, if there is one.
async fn read<'a, F: ReadNorFlash>(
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
