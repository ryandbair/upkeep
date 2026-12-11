//! Updates for an embassy-boot bootloader: the image of the ACTIVE partition goes to the DFU
//! partition, which the bootloader swaps in, and swaps back if the new firmware does not
//! confirm itself.
//!
//! The partitions come from the linker script (`__bootloader_dfu_start` etc., which embassy-boot
//! reads, and `__bootloader_active_start`/`_end`); the length of the running image from upkeep's
//! `memory.x` (`__upkeep_image_len`: the end of what the linker put in ACTIVE).

use ::embassy_boot::{
    AlignedBuffer, FirmwareUpdater, FirmwareUpdaterConfig, FirmwareUpdaterError, State,
};
use defmt::error;
use embassy_embedded_hal::flash::partition::Partition;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::Mutex;
use embedded_storage_async::nor_flash::{NorFlash, ReadNorFlash};

use super::{Boot, RunningImage, SlotError, Slots};

/// The DFU partition of embassy-boot in a `flash`, which the firmware shares with its other
/// users (the Matter store, say).
pub struct EmbassyBoot<F: NorFlash + 'static> {
    flash: &'static Mutex<NoopRawMutex, F>,
}

impl<F: NorFlash> EmbassyBoot<F> {
    pub const fn new(flash: &'static Mutex<NoopRawMutex, F>) -> Self {
        Self { flash }
    }

    fn updater<'s>(
        &self,
        state: &'s mut StateBuffer,
    ) -> FirmwareUpdater<'s, Partition<'static, NoopRawMutex, F>, Partition<'static, NoopRawMutex, F>>
    {
        FirmwareUpdater::new(
            FirmwareUpdaterConfig::from_linkerfile(self.flash, self.flash),
            state.get::<F>(),
        )
    }
}

/// The ACTIVE partition: its offsets in the flash.
fn active() -> (usize, usize) {
    unsafe extern "C" {
        static __bootloader_active_start: u32;
        static __bootloader_active_end: u32;
    }
    // The addresses of these symbols are the values
    (
        (&raw const __bootloader_active_start) as usize,
        (&raw const __bootloader_active_end) as usize,
    )
}

impl<F: NorFlash> Slots for EmbassyBoot<F> {
    /// An image of the ACTIVE partition (DFU is one page larger, for the swap).
    async fn capacity(&mut self) -> usize {
        let (start, end) = active();
        end - start
    }

    /// From the start of ACTIVE to the end of what the linker put there; the updater hashes it
    /// for its ID.
    async fn running(&mut self) -> Option<RunningImage> {
        unsafe extern "C" {
            static __upkeep_image_len: u32;
        }
        Some(RunningImage {
            len: (&raw const __upkeep_image_len) as usize,
            id: None,
        })
    }

    async fn read_running(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), SlotError> {
        let (start, end) = active();
        Partition::new(self.flash, start as u32, (end - start) as u32)
            .read(offset as u32, buf)
            .await
            .map_err(|_| {
                error!("update: cannot read the running firmware");
                SlotError
            })
    }

    async fn boot(&mut self) -> Boot {
        let mut state = StateBuffer::new();
        match self.updater(&mut state).get_state().await {
            Ok(State::Swap) => Boot::Trial,
            Ok(State::Revert) => Boot::RolledBack,
            Ok(_) => Boot::Confirmed,
            Err(e) => {
                error!("update: cannot read the boot state: {}", e);
                Boot::Confirmed
            }
        }
    }

    async fn write(&mut self, offset: usize, data: &[u8]) -> Result<(), SlotError> {
        let mut state = StateBuffer::new();
        logged(self.updater(&mut state).write_firmware(offset, data).await)
    }

    async fn read(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), SlotError> {
        let mut state = StateBuffer::new();
        logged(self.updater(&mut state).read_dfu(offset as u32, buf).await)
    }

    async fn activate(&mut self) -> Result<(), SlotError> {
        let mut state = StateBuffer::new();
        logged(self.updater(&mut state).mark_updated().await)
    }

    async fn confirm(&mut self) -> Result<(), SlotError> {
        let mut state = StateBuffer::new();
        logged(self.updater(&mut state).mark_booted().await)
    }
}

fn logged(result: Result<(), FirmwareUpdaterError>) -> Result<(), SlotError> {
    result.map_err(|e| {
        error!("update: {}", e);
        SlotError
    })
}

/// The buffer of the state partition for embassy-boot: the larger of the write and read sizes
/// of the flash, aligned for it.
struct StateBuffer(AlignedBuffer<64>);

impl StateBuffer {
    fn new() -> Self {
        Self(AlignedBuffer([0; 64]))
    }

    fn get<F: NorFlash>(&mut self) -> &mut [u8] {
        let len = F::WRITE_SIZE.max(F::READ_SIZE);
        assert!(len <= self.0.0.len());
        &mut self.0.0[..len]
    }
}
