//! The ESP32 platform (esp-hal): the RTC watchdog, why the chip reset, the internal flash as the
//! partitions of its partition table, and the RAM that the crash record keeps across restarts.

use defmt::error;
use embassy_time::Duration;
use embedded_storage_async::nor_flash::{
    ErrorType, MultiwriteNorFlash, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};
use esp_bootloader_esp_idf::partitions::{
    FlashStorage, PARTITION_TABLE_MAX_LEN, PartitionType, read_partition_table,
};
use esp_hal::peripherals::RTC_TIMER;
use esp_hal::rtc_cntl::{Rtc, RwdtStage};
#[cfg(feature = "esp32c6")]
use rs_matter_embassy::matter::BootReason;

/// Restart the device.
pub(crate) fn restart() -> ! {
    esp_hal::system::software_reset()
}

/// The RTC watchdog, which resets the whole chip.
pub struct Watchdog {
    rtc: Rtc<'static>,
    timeout: Duration,
}

impl Watchdog {
    /// Start the RTC watchdog: the chip resets unless [`run`](Self::run) feeds it within
    /// `timeout`.
    pub fn start(rtc: RTC_TIMER<'static>, timeout: Duration) -> Self {
        let mut rtc = Rtc::new(rtc);
        let stage = esp_hal::time::Duration::from_millis(timeout.as_millis());
        rtc.rwdt.set_timeout(RwdtStage::Stage0, stage);
        rtc.rwdt.enable();
        Self { rtc, timeout }
    }

    /// Keep it fed: [`watchdog::run`](crate::watchdog::run).
    pub async fn run(mut self) -> ! {
        crate::watchdog::run(self.timeout, || self.rtc.rwdt.feed()).await
    }
}

/// Why the chip last reset, as esp-hal reads it.
#[cfg(feature = "esp32c6")]
#[derive(Clone, Copy)]
pub struct Reset(Option<esp_hal::rtc_cntl::SocResetReason>);

#[cfg(feature = "esp32c6")]
impl Reset {
    /// What the chip says.
    pub fn read() -> Self {
        Self(esp_hal::system::reset_reason())
    }

    /// Whether the RTC watchdog reset the chip: the firmware hung.
    pub fn by_watchdog(self) -> bool {
        use esp_hal::rtc_cntl::SocResetReason::*;
        matches!(self.0, Some(CoreRtcWdt | Cpu0RtcWdt | SysRtcWdt))
    }

    /// Why the previous run ended, when the chip knows: for [`crash::init`](crate::crash::init).
    pub fn restart(self) -> Option<&'static str> {
        self.by_watchdog()
            .then_some("by the watchdog: the firmware hung")
    }

    /// The boot reason as far as the chip knows: power-on, brown-out, or a reset request (a
    /// restart of the firmware, the debug probe). For
    /// [`diagnostics::boot_reason`](crate::diagnostics::boot_reason).
    pub fn boot_reason(self) -> BootReason {
        use esp_hal::rtc_cntl::SocResetReason::*;
        match self.0 {
            Some(ChipPowerOn) => BootReason::PowerOnReboot,
            Some(SysBrownOut) => BootReason::BrownOutReset,
            Some(CoreSw | Cpu0Sw | CoreUsbUart | CoreUsbJtag | Cpu0JtagCpu) => {
                BootReason::SoftwareReset
            }
            _ => BootReason::Unspecified,
        }
    }
}

/// The application-defined partition type of upkeep's partition tables (`partitions.csv` of the
/// templates), which `upkeep provision` looks for too.
pub const PARTITION_TYPE: u8 = 0x40;

/// The sub-type of the FACTORY partition: the commissioning data (`upkeep provision`).
pub const FACTORY_PARTITION: u8 = 0x00;

/// The sub-type of the MATTER partition: the Matter state.
pub const MATTER_PARTITION: u8 = 0x01;

/// The crash record: RTC fast memory, which a restart keeps and a power-on zeroes.
///
/// Its address only stays the same across firmwares whose other RTC fast memory statics are the
/// same; in the firmware an update rolls back to, a record left by another layout fails its
/// checks, and goes unreported.
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut CRASH: [u32; 64] = [0; 64];

pub(crate) fn crash_record() -> *mut [u32; 64] {
    &raw mut CRASH
}

/// The internal flash, as an `embedded-storage` NOR flash, for partitions of it to be shared
/// (`embassy_embedded_hal::flash::partition::Partition`): the Matter store, the FACTORY record,
/// firmware updates.
///
/// Only ever write and erase it through a partition other than the running firmware's: writing
/// flash that is mapped for the running code would change that code under it.
pub struct Flash<'d>(pub FlashStorage<'d>);

/// What the flash driver failed at.
#[derive(Debug, defmt::Format)]
pub struct FlashError(#[defmt(Debug2Format)] pub esp_hal::flash::Error);

impl NorFlashError for FlashError {
    fn kind(&self) -> NorFlashErrorKind {
        match self.0 {
            esp_hal::flash::Error::NotAligned => NorFlashErrorKind::NotAligned,
            esp_hal::flash::Error::OutOfBounds => NorFlashErrorKind::OutOfBounds,
            _ => NorFlashErrorKind::Other,
        }
    }
}

/// Words staged between byte slices and the word-based driver, which wants them in RAM.
const BOUNCE_WORDS: usize = 64;

impl<'d> Flash<'d> {
    /// The internal flash of `flash`.
    pub fn new(flash: esp_hal::peripherals::FLASH<'d>) -> Self {
        match esp_hal::flash::Flash::new(flash, Default::default()) {
            Ok(flash) => Self(flash),
            Err(e) => panic!("flash: {:?}", e),
        }
    }

    /// The offset and size of the partition of type `raw_type` and sub-type `raw_subtype` (an
    /// application-defined type, 0x40 to 0xFE), from the partition table.
    pub fn partition(&mut self, raw_type: u8, raw_subtype: u8) -> Option<(u32, u32)> {
        let mut table = [0; PARTITION_TABLE_MAX_LEN];
        let found = read_partition_table(&mut self.0, &mut table).and_then(|table| {
            table.find_partition(PartitionType::Custom {
                raw_type,
                raw_subtype,
            })
        });
        match found {
            Ok(Some(entry)) => Some((entry.offset(), entry.len())),
            Ok(None) => None,
            Err(e) => {
                error!("flash: cannot read the partition table: {}", e);
                None
            }
        }
    }

    /// The offset and size of the FACTORY partition.
    ///
    /// # Panics
    ///
    /// If the partition table has none: the device was flashed with another partition table
    /// than upkeep's.
    pub fn factory(&mut self) -> (u32, u32) {
        let found = self.partition(PARTITION_TYPE, FACTORY_PARTITION);
        defmt::unwrap!(found, "no factory partition: flash with partitions.csv")
    }

    /// The offset and size of the MATTER partition.
    ///
    /// # Panics
    ///
    /// As [`factory`](Self::factory).
    pub fn matter(&mut self) -> (u32, u32) {
        let found = self.partition(PARTITION_TYPE, MATTER_PARTITION);
        defmt::unwrap!(found, "no matter partition: flash with partitions.csv")
    }
}

impl ErrorType for Flash<'_> {
    type Error = FlashError;
}

impl ReadNorFlash for Flash<'_> {
    const READ_SIZE: usize = 4;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), FlashError> {
        let mut words = [0u32; BOUNCE_WORDS];
        let mut offset = offset;
        for chunk in bytes.chunks_mut(BOUNCE_WORDS * 4) {
            let words = &mut words[..chunk.len().div_ceil(4)];
            self.0.read(offset, words).map_err(FlashError)?;
            for (bytes, word) in chunk.chunks_mut(4).zip(words.iter()) {
                bytes.copy_from_slice(&word.to_ne_bytes()[..bytes.len()]);
            }
            offset += chunk.len() as u32;
        }
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl NorFlash for Flash<'_> {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 4096;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FlashError> {
        let mut words = [0u32; BOUNCE_WORDS];
        let mut offset = offset;
        for chunk in bytes.chunks(BOUNCE_WORDS * 4) {
            let (bytes, []) = chunk.as_chunks::<4>() else {
                return Err(FlashError(esp_hal::flash::Error::NotAligned));
            };
            let words = &mut words[..bytes.len()];
            for (word, bytes) in words.iter_mut().zip(bytes) {
                *word = u32::from_ne_bytes(*bytes);
            }
            // SAFETY: only written through partitions other than the running firmware's (see
            // the type)
            unsafe { self.0.write(offset, words) }.map_err(FlashError)?;
            offset += chunk.len() as u32;
        }
        Ok(())
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), FlashError> {
        // SAFETY: as for `write`
        unsafe { self.0.erase(from, to) }.map_err(FlashError)
    }
}

/// NOR flash takes a word written again with more bits cleared (no flash encryption).
impl MultiwriteNorFlash for Flash<'_> {}

// The crash record fills its storage exactly
const _: () = assert!(size_of::<[u32; 64]>() == size_of::<crate::crash::Record>());
