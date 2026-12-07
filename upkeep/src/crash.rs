//! Crashes: a panic or a fault restarts the device, after keeping a description of it in RAM
//! that survives the restart, for the next boot to log. With a debug probe attached, a panic
//! stops at a breakpoint instead, for the probe to show.
//!
//! With a watchdog (the firmware's), the device never stays hung or halted, and the log (also
//! over the network) says why it restarted.
//!
//! Where the record lives depends on the platform:
//! - `cortex-m`: at `__upkeep_crash`, which the linker script must define: the address of 256
//!   bytes of RAM at the same place in every firmware (an update that crashes is reported by the
//!   one it rolls back to), that nothing else uses, the bootloader included: e.g. the RP2350
//!   `layout.x` of `templates/rp2350`.
//! - `esp`: in RTC fast memory, which restarts keep (see `esp::crash_record`).

use core::cell::RefCell;
use core::fmt::{self, Write as _};

use critical_section::Mutex;
use defmt::{info, warn};

/// What the previous run left; survives a restart (not a power cycle).
#[repr(C)]
pub(crate) struct Record {
    magic: u32,
    len: u32,
    text: [u8; TEXT_SIZE],
}

const TEXT_SIZE: usize = 248;
const MAGIC: u32 = 0xC4A5_11ED;

/// The record. Only touched at boot, before anything else runs, and on the way to a restart.
#[cfg(feature = "cortex-m")]
fn record_ptr() -> *mut Record {
    unsafe extern "C" {
        static mut __upkeep_crash: Record;
    }
    &raw mut __upkeep_crash
}

/// The record. Only touched at boot, before anything else runs, and on the way to a restart.
#[cfg(feature = "esp")]
fn record_ptr() -> *mut Record {
    crate::esp::crash_record().cast()
}

/// What this boot knows, for [`log_status`].
#[derive(Clone, Copy)]
struct Status {
    banner: &'static str,
    restart: Option<&'static str>,
    crash: Option<([u8; TEXT_SIZE], usize)>,
}

static STATUS: Mutex<RefCell<Status>> = Mutex::new(RefCell::new(Status {
    banner: "",
    restart: None,
    crash: None,
}));

/// Take the record of the previous run, and log it. `banner` names the firmware (and its
/// version); `restart` is why the device restarted, if the firmware knows (from its watchdog).
///
/// Call it first thing: the record is in RAM that the program does not initialize.
pub fn init(banner: &'static str, restart: Option<&'static str>) {
    // SAFETY: nothing else runs yet; the record is read as plain bytes, and only trusted with
    // its magic and a sane length
    let crash = unsafe {
        let record = record_ptr();
        let crash = ((*record).magic == MAGIC && (*record).len as usize <= TEXT_SIZE)
            .then(|| ((*record).text, (*record).len as usize));
        (*record).magic = 0;
        crash
    };

    critical_section::with(|cs| {
        *STATUS.borrow_ref_mut(cs) = Status {
            banner,
            restart,
            crash,
        }
    });
    log_status();
}

/// Whether the previous run crashed (a panic or a hard fault).
pub fn crashed() -> bool {
    critical_section::with(|cs| STATUS.borrow_ref(cs).crash.is_some())
}

/// Log the firmware, and why the previous run ended.
pub fn log_status() {
    let status = critical_section::with(|cs| *STATUS.borrow_ref(cs));

    info!("{=str}", status.banner);
    if let Some(restart) = status.restart {
        warn!("Restarted: {=str}", restart);
    }
    if let Some((text, len)) = &status.crash {
        let text = core::str::from_utf8(&text[..*len]).unwrap_or("(garbled)");
        warn!("The previous run crashed: {=str}", text);
    }
}

/// Keep `args` for the next boot, unless something is kept already.
fn record(args: fmt::Arguments) {
    // SAFETY: only called on the way to a restart, with interrupts disabled
    let record = unsafe { &mut *record_ptr() };
    if record.magic == MAGIC {
        return;
    }

    let mut text = Text {
        buf: &mut record.text,
        len: 0,
    };
    let _ = text.write_fmt(args);
    record.len = text.len as u32;
    record.magic = MAGIC;
}

/// A `fmt::Write` that cuts off what does not fit.
struct Text<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl fmt::Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.buf.len() - self.len;
        // Cut at a character boundary
        let mut end = s.len().min(room);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.buf[self.len..self.len + end].copy_from_slice(&s.as_bytes()[..end]);
        self.len += end;
        Ok(())
    }
}

#[cfg(feature = "cortex-m")]
mod handlers {
    use core::panic::PanicInfo;
    use core::sync::atomic::{AtomicBool, Ordering};

    use cortex_m::peripheral::DCB;
    use cortex_m_rt::{ExceptionFrame, exception};
    use defmt::error;

    use super::record;

    static PANICKING: AtomicBool = AtomicBool::new(false);

    #[panic_handler]
    fn panic(info: &PanicInfo) -> ! {
        cortex_m::interrupt::disable();

        // A panic while panicking (in the logger, say): just restart
        if !PANICKING.swap(true, Ordering::Relaxed) {
            record(format_args!("{}", info));
            if !crate::logger::in_logger() {
                error!("{}", defmt::Display2Format(info));
            }
        }

        if DCB::is_debugger_attached() {
            // Stop here, for the probe to show where (without a probe, the hard fault handler
            // restarts)
            cortex_m::asm::udf()
        }
        crate::restart()
    }

    #[exception]
    unsafe fn HardFault(frame: &ExceptionFrame) -> ! {
        record(format_args!(
            "hard fault at PC {:#010x} (LR {:#010x})",
            frame.pc(),
            frame.lr()
        ));
        crate::restart()
    }
}

/// Faults are panics too: esp-hal's exception handler (its `exception-handler` feature) panics
/// with the cause and the registers.
#[cfg(feature = "esp")]
mod handlers {
    use core::panic::PanicInfo;
    use core::sync::atomic::{AtomicBool, Ordering};

    use defmt::error;

    use super::record;

    static PANICKING: AtomicBool = AtomicBool::new(false);

    #[panic_handler]
    fn panic(info: &PanicInfo) -> ! {
        // Interrupts off for good: nothing else runs on the way to the restart
        // SAFETY: never released
        let _ = unsafe { critical_section::acquire() };

        // A panic while panicking (in the logger, say): just restart
        if !PANICKING.swap(true, Ordering::Relaxed) {
            record(format_args!("{}", info));
            if !crate::logger::in_logger() {
                error!("{}", defmt::Display2Format(info));
            }
        }

        if esp_hal::debugger::debugger_connected() {
            // Stop here, for the probe to show where
            // SAFETY: a breakpoint, which the debugger takes
            unsafe { core::arch::asm!("ebreak") }
        }
        crate::restart()
    }
}
