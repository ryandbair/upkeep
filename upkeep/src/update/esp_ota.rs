//! Updates in the OTA slots of the ESP-IDF bootloader: the ESP app image goes to the OTA app
//! partition that is not running, and the OTA data partition tells the bootloader to start it.
//!
//! The trial is the firmware's own, with the image states of the OTA data, as ESP-IDF's
//! application rollback does it in its bootloader (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`),
//! which the prebuilt bootloaders that espflash flashes do not have: those start the selected
//! slot whatever its state, unless it is aborted or invalid. So:
//!
//! - an update is selected in state `New`;
//! - its first boot finds `New`, and sets `PendingVerify`: on trial;
//! - confirming it sets `Valid`;
//! - a boot that finds `PendingVerify` follows one that did not confirm (a crash, a hang, the
//!   trial timeout, a power cut): it sets `Aborted` and restarts, and the bootloader starts the
//!   other slot, the previous firmware.
//!
//! So the firmware needs the bootloader without application rollback: with it, the bootloader
//! sets `PendingVerify` itself, and the first boot of an update would roll it back.

use defmt::error;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::Mutex;
use esp_bootloader_esp_idf::ota::OtaImageState;
use esp_bootloader_esp_idf::ota_updater::OtaUpdater;
use esp_bootloader_esp_idf::partitions::{Error, FlashStorage, PARTITION_TABLE_MAX_LEN};

use super::{Boot, SlotError, Slots};
use crate::esp::Flash;

/// The OTA slots of the ESP-IDF bootloader in a `flash`, which the firmware shares with its other
/// users (the Matter store, say).
pub struct EspOta {
    flash: &'static Mutex<NoopRawMutex, Flash<'static>>,
}

impl EspOta {
    pub const fn new(flash: &'static Mutex<NoopRawMutex, Flash<'static>>) -> Self {
        Self { flash }
    }

    /// Run `f` on the OTA data of the flash; logs a failure as `what`.
    async fn with_ota<R>(
        &self,
        what: &str,
        f: impl FnOnce(&mut OtaUpdater<'_, '_>) -> Result<R, Error>,
    ) -> Result<R, SlotError> {
        let mut flash = self.flash.lock().await;
        ota(&mut flash.0, f).map_err(|e| {
            error!("update: cannot {=str}: {}", what, e);
            SlotError
        })
    }
}

/// Run `f` on the OTA data of `flash`.
fn ota<R>(
    flash: &mut FlashStorage<'_>,
    f: impl FnOnce(&mut OtaUpdater<'_, '_>) -> Result<R, Error>,
) -> Result<R, Error> {
    let mut table = [0; PARTITION_TABLE_MAX_LEN];
    f(&mut OtaUpdater::new(flash, &mut table)?)
}

impl Slots for EspOta {
    async fn capacity(&mut self) -> usize {
        self.with_ota("find the next OTA slot", |ota| {
            Ok(ota.next_partition()?.0.partition_size())
        })
        .await
        .unwrap_or(0)
    }

    async fn boot(&mut self) -> Boot {
        let state = self
            .with_ota("read the OTA state", |ota| match ota.current_ota_state() {
                // Never updated
                Err(Error::InvalidState) => Ok(OtaImageState::Undefined),
                state => state,
            })
            .await;

        match state {
            Ok(OtaImageState::New) => {
                let trial = self
                    .with_ota("start the trial", |ota| {
                        ota.set_current_ota_state(OtaImageState::PendingVerify)
                    })
                    .await;
                if trial.is_ok() {
                    Boot::Trial
                } else {
                    Boot::Confirmed
                }
            }
            Ok(OtaImageState::PendingVerify) => {
                error!("update: the new firmware did not confirm itself; rolling back");
                let _ = self
                    .with_ota("roll back", |ota| {
                        ota.set_current_ota_state(OtaImageState::Aborted)
                    })
                    .await;
                crate::restart()
            }
            // The selected slot failed, so the bootloader started the other one
            Ok(OtaImageState::Aborted | OtaImageState::Invalid) => Boot::RolledBack,
            Ok(OtaImageState::Valid | OtaImageState::Undefined) | Err(SlotError) => {
                Boot::Confirmed
            }
        }
    }

    async fn write(&mut self, offset: usize, data: &[u8]) -> Result<(), SlotError> {
        self.with_ota("write the next OTA slot", |ota| {
            let (mut slot, _) = ota.next_partition()?;
            // Erase the sectors this write starts, in order
            let start = (offset as u32).next_multiple_of(SECTOR);
            let end = ((offset + data.len()) as u32).next_multiple_of(SECTOR);
            if start < end {
                slot.erase(start, end)?;
            }
            slot.write(offset as u32, data)
        })
        .await
    }

    async fn read(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), SlotError> {
        self.with_ota("read the next OTA slot", |ota| {
            ota.next_partition()?.0.read(offset as u32, buf)
        })
        .await
    }

    async fn activate(&mut self) -> Result<(), SlotError> {
        self.with_ota("select the next OTA slot", |ota| {
            ota.activate_next_partition()?;
            ota.set_current_ota_state(OtaImageState::New)
        })
        .await
    }

    async fn confirm(&mut self) -> Result<(), SlotError> {
        self.with_ota("confirm the firmware", |ota| {
            ota.set_current_ota_state(OtaImageState::Valid)
        })
        .await
    }
}

/// The flash sector, the unit of erasing.
const SECTOR: u32 = 4096;
