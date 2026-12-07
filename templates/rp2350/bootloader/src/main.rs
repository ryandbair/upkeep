//! The bootloader of an RP2350 board: embassy-boot, with the partitions of `layout.x`.
//!
//! On every boot it looks at the update state: it swaps a new firmware into ACTIVE (keeping the
//! previous one in DFU), or swaps the previous one back if the new one restarted without
//! confirming itself; then it starts ACTIVE. It starts the watchdog, which the firmware keeps
//! fed, so a firmware that hangs on trial is rolled back too.
#![no_std]
#![no_main]

use core::cell::RefCell;

use cortex_m_rt::{entry, exception};
use embassy_boot_rp::{BootLoader, BootLoaderConfig, WatchdogFlash};
use embassy_sync::blocking_mutex::Mutex;
use embassy_time::Duration;

const FLASH_SIZE: usize = 4 * 1024 * 1024;

#[entry]
fn main() -> ! {
    let p = embassy_rp::init(Default::default());

    // Feeds the watchdog on every flash operation of the swap
    let flash = WatchdogFlash::<FLASH_SIZE>::start(p.FLASH, p.WATCHDOG, Duration::from_secs(8));
    let flash = Mutex::new(RefCell::new(flash));

    let config = BootLoaderConfig::from_linkerfile_blocking(&flash, &flash, &flash);
    let active = config.active.offset();
    let bootloader: BootLoader = BootLoader::prepare(config);

    // SAFETY: ACTIVE holds a firmware linked for it
    unsafe { bootloader.load(embassy_rp::flash::FLASH_BASE as u32 + active) }
}

#[unsafe(no_mangle)]
#[cfg_attr(target_os = "none", unsafe(link_section = ".HardFault.user"))]
unsafe extern "C" fn HardFault() {
    cortex_m::peripheral::SCB::sys_reset();
}

#[exception]
unsafe fn DefaultHandler(_: i16) -> ! {
    cortex_m::peripheral::SCB::sys_reset();
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    cortex_m::peripheral::SCB::sys_reset();
}
