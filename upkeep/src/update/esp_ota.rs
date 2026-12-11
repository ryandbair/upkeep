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
use esp_bootloader_esp_idf::partitions::{
    AutoFlashRegion, Error, FlashStorage, PARTITION_TABLE_MAX_LEN, PartitionEntry,
    read_partition_table,
};
use upkeep_wire::update::ID_LEN;

use super::{Boot, RunningImage, SlotError, Slots};
use crate::esp::Flash;

/// The OTA slots of the ESP-IDF bootloader in a `flash`, which the firmware shares with its other
/// users (the Matter store, say).
pub struct EspOta {
    flash: &'static Mutex<NoopRawMutex, Flash<'static>>,
    /// The partition the firmware runs from, once found.
    running: Option<PartitionEntry>,
}

impl EspOta {
    pub const fn new(flash: &'static Mutex<NoopRawMutex, Flash<'static>>) -> Self {
        Self {
            flash,
            running: None,
        }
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

/// The length and appended SHA-256 of the ESP app image at the start of `region`, as the
/// bootloader reads them (ESP-IDF's `esp_image_get_metadata`): the header, the segments, the
/// checksum byte padded to 16 bytes, the hash.
fn app_image(region: &mut AutoFlashRegion<'_, '_>) -> Result<RunningImage, Error> {
    const MAGIC: u8 = 0xE9;
    const MAX_SEGMENTS: u8 = 16;
    let size = region.partition_size() as u32;
    let mut header = [0; 24];
    region.read(0, &mut header)?;
    if header[0] != MAGIC || header[1] > MAX_SEGMENTS {
        return Err(Error::InvalidImage);
    }
    let mut len = header.len() as u32;
    for _ in 0..header[1] {
        let mut segment = [0; 8];
        region.read(len, &mut segment)?;
        let data = u32::from_le_bytes([segment[4], segment[5], segment[6], segment[7]]);
        len = (data < size)
            .then(|| len + 8 + data)
            .filter(|&len| len <= size)
            .ok_or(Error::InvalidImage)?;
    }
    len = (len + 1).next_multiple_of(16);
    let id = if header[23] != 0 {
        let mut id = [0; ID_LEN];
        region.read(len, &mut id)?;
        len += ID_LEN as u32;
        Some(id)
    } else {
        None
    };
    if len > size {
        return Err(Error::InvalidImage);
    }
    Ok(RunningImage {
        len: len as usize,
        id,
    })
}

impl Slots for EspOta {
    async fn capacity(&mut self) -> usize {
        self.with_ota("find the next OTA slot", |ota| {
            Ok(ota.next_partition()?.0.partition_size())
        })
        .await
        .unwrap_or(0)
    }

    /// The image of the partition the bootloader started; its ID is the SHA-256 appended to it.
    async fn running(&mut self) -> Option<RunningImage> {
        let mut flash = self.flash.lock().await;
        let mut table = [0; PARTITION_TABLE_MAX_LEN];
        let entry = match read_partition_table(&mut flash.0, &mut table)
            .and_then(|table| table.booted_partition())
        {
            Ok(Some(entry)) => entry,
            Ok(None) => {
                error!("update: cannot tell which partition the firmware runs from");
                return None;
            }
            Err(e) => {
                error!("update: cannot read the partition table: {}", e);
                return None;
            }
        };
        self.running = Some(entry);
        app_image(&mut entry.as_auto_flash_region(&mut flash.0))
            .inspect_err(|e| error!("update: cannot read the running firmware's image: {}", e))
            .ok()
    }

    async fn read_running(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), SlotError> {
        let Some(entry) = self.running else {
            return Err(SlotError);
        };
        let mut flash = self.flash.lock().await;
        entry
            .as_auto_flash_region(&mut flash.0)
            .read(offset as u32, buf)
            .map_err(|e| {
                error!("update: cannot read the running firmware: {}", e);
                SlotError
            })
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
            Ok(OtaImageState::Valid | OtaImageState::Undefined) | Err(SlotError) => Boot::Confirmed,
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
