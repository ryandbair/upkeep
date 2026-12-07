//! The node diagnostics that controllers show (Home Assistant: the device's diagnostic
//! entities), which rs-matter serves but leaves to the device to keep:
//!
//! - `RebootCount` (General Diagnostics) counts a boot only once it is recorded: [`persist`]
//!   records it once the boot has lasted [`HEALTHY`], so a boot loop does not wear the flash.
//! - `TotalOperationalHours`: [`persist`] records them every hour.
//! - `BootReason`: [`boot_reason`] makes it from what `upkeep` knows (an update, a crash) and
//!   what the chip knows; the firmware sets it with `Matter::set_boot_reason`.
//! - `RSSI` (Wi-Fi Network Diagnostics): the Wi-Fi driver keeps it current, but nothing tells
//!   subscribers that it changed, so they keep the first value read. [`WifiRefresh`] does.

use defmt::{info, warn};
use embassy_time::{Duration, Timer};
use rs_matter_embassy::matter::dm::clusters::wifi_diag;
use rs_matter_embassy::matter::dm::endpoints::ROOT_ENDPOINT_ID;
use rs_matter_embassy::matter::dm::persist::KvBlobStoreAccess;
use rs_matter_embassy::matter::dm::{
    AttrId, Handler, HandlerContext, MatchContext, NonBlockingHandler, ReadContext, ReadReply,
};
use rs_matter_embassy::matter::error::{Error, ErrorCode};
use rs_matter_embassy::matter::{BootReason, Matter};

/// How long a boot must last to count in `RebootCount`.
pub const HEALTHY: Duration = Duration::from_secs(60);

/// How often the operational hours are recorded.
const HOURS: Duration = Duration::from_secs(60 * 60);

/// How often subscribers are told to read the RSSI again.
const RSSI_REFRESH: Duration = Duration::from_secs(60);

/// Record the reboot count once the boot is healthy, then the operational hours every hour.
pub async fn persist<K: KvBlobStoreAccess>(matter: &Matter<'_>, kv: K) -> ! {
    Timer::after(HEALTHY).await;
    match matter.persist_reboot_count(&kv) {
        Ok(()) => info!("diagnostics: boot {} recorded", matter.reboot_count()),
        Err(e) => warn!("diagnostics: cannot record the reboot count: {}", e),
    }

    loop {
        Timer::after(HOURS).await;
        if let Err(e) = matter.persist_operational_hours(&kv) {
            warn!("diagnostics: cannot record the operational hours: {}", e);
        }
    }
}

/// What ended the previous run, as `upkeep` knows it: this boot is a new firmware on trial
/// (`updated`); the previous run crashed or hung (the crash record, the watchdog). Otherwise
/// `chip`: what the chip says (power-on, brown-out, reset pin, ...).
pub fn boot_reason(updated: bool, watchdog: bool, chip: BootReason) -> BootReason {
    if updated {
        BootReason::SoftwareUpdateCompleted
    } else if watchdog {
        BootReason::HardwareWatchdogReset
    } else if crate::crash::crashed() {
        BootReason::SoftwareReset
    } else {
        chip
    }
}

/// A handler that serves nothing, and tells the subscribers to read the RSSI again every
/// minute. Chain it with a matcher that never matches.
pub struct WifiRefresh;

impl NonBlockingHandler for WifiRefresh {}

impl Handler for WifiRefresh {
    fn read(&self, _ctx: impl ReadContext, _reply: impl ReadReply) -> Result<(), Error> {
        Err(ErrorCode::AttributeNotFound.into())
    }

    fn bump_dataver(&self, _ctx: impl MatchContext) {}

    async fn run(&self, ctx: impl HandlerContext) -> Result<(), Error> {
        loop {
            Timer::after(RSSI_REFRESH).await;
            ctx.notify_attr_changed(
                ROOT_ENDPOINT_ID,
                wifi_diag::FULL_CLUSTER.id,
                wifi_diag::AttributeId::Rssi as AttrId,
            );
        }
    }
}
