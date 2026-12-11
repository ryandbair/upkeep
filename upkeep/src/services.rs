//! What the device serves next to Matter, on its own TCP ports: the log ([`logger::serve`]),
//! firmware updates ([`Updater::serve`]) and, with the `capture` feature, the bus capture
//! (`capture::serve`). They run as the user task of the Matter stack, on its native network
//! stack: `embassy-net` (Wi-Fi, Ethernet), or OpenThread (Thread, with the `openthread`
//! feature).

use core::future::pending;

use defmt::info;
use embassy_futures::join::join4;
use embassy_futures::select::{Either, select};
use embassy_net::iface::Iface;
use embassy_net::wire::HardwareAddress;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use rs_matter_embassy::enet::EnetStackId;
use rs_matter_embassy::matter::dm::clusters::gen_diag::NetifDiag;
use rs_matter_embassy::matter::dm::networks::NetChangeNotif;
use rs_matter_embassy::matter::error::Error;
use rs_matter_embassy::stack::UserTask;
use rs_matter_embassy::stack::net::{NativeTask, NetStack};

use crate::logger;
use crate::net::{Enet, Tcp};
use crate::update::{self, Slots, Updater, Work};

/// The socket buffers, kept out of the futures (which live in the bump arena of the stack).
/// OpenThread has its own. And what receiving an update works in.
struct Buffers {
    log_rx: [u8; 64],
    log_tx: [u8; 2048],
    update_rx: [u8; update::CHUNK],
    update_tx: [u8; 64],
    update: Work,
    #[cfg(feature = "capture")]
    capture_rx: [u8; 64],
    #[cfg(feature = "capture")]
    capture_tx: [u8; 1536],
}

/// The stack runs the user task once per phase (commissioning, operational), one at a time.
static BUFFERS: Mutex<CriticalSectionRawMutex, Buffers> = Mutex::new(Buffers {
    log_rx: [0; 64],
    log_tx: [0; 2048],
    update_rx: [0; update::CHUNK],
    update_tx: [0; 64],
    update: Work::new(),
    #[cfg(feature = "capture")]
    capture_rx: [0; 64],
    #[cfg(feature = "capture")]
    capture_tx: [0; 1536],
});

/// The user task of the Matter stack (its `RunOptions`), serving the log, updates and the
/// capture.
pub struct Services<S: Slots + 'static> {
    pub updater: &'static Updater<S>,
}

impl<S: Slots> UserTask for Services<S> {
    async fn run<N, I>(&mut self, net_stack: N, _netif: I) -> Result<(), Error>
    where
        N: NetStack,
        I: NetifDiag + NetChangeNotif,
    {
        let updater = self.updater;
        if net_stack
            .run_native(EnetServices { updater })
            .await
            .is_none()
        {
            #[cfg(feature = "openthread")]
            net_stack.run_native(ot::OtServices { updater }).await;
        }
        // Nothing to serve on (no stack this crate knows), or the servers stopped for lack of
        // sockets: Matter keeps running
        pending().await
    }
}

/// Serve everything on `tcp`, next to `announce`.
async fn serve<T: Tcp, S: Slots>(tcp: &T, updater: &Updater<S>, announce: impl Future) {
    let mut buffers = BUFFERS.lock().await;
    let Buffers {
        log_rx,
        log_tx,
        update_rx,
        update_tx,
        update,
        #[cfg(feature = "capture")]
        capture_rx,
        #[cfg(feature = "capture")]
        capture_tx,
    } = &mut *buffers;

    #[cfg(feature = "capture")]
    let capture = crate::capture::serve(tcp, capture_rx, capture_tx);
    #[cfg(not(feature = "capture"))]
    let capture = core::future::ready(());

    join4(
        announce,
        logger::serve(tcp, log_rx, log_tx),
        updater.serve(tcp, update_rx, update_tx, update),
        capture,
    )
    .await;
}

struct EnetServices<S: Slots + 'static> {
    updater: &'static Updater<S>,
}

impl<'a, S: Slots> NativeTask<'a> for EnetServices<S> {
    type StackId = EnetStackId;
    type Output = ();

    async fn run(self, iface: Iface<'a>) {
        serve(
            &Enet(iface.stack()),
            self.updater,
            announce(iface, self.updater),
        )
        .await
    }
}

/// Log where the device can be reached whenever it gets on the network, and confirm a firmware
/// on trial, which got there.
///
/// On the network is the link up: with the IPv6 link-local address that `embassy-net` gives it,
/// which is all Matter needs, and on which the services answer. An address from DHCPv4 (or
/// SLAAC) is logged when it comes; a network without one does not keep the device off it.
async fn announce<S: Slots>(iface: Iface<'_>, updater: &Updater<S>) {
    // The mDNS responder of rs-matter-stack names the host after the MAC of the interface as it
    // keeps it: 8 bytes, a 6-byte MAC padded with zeroes
    let mut mac = [0; 8];
    // Irrefutable with only Ethernet-medium interfaces built in
    #[allow(irrefutable_let_patterns)]
    if let HardwareAddress::Ethernet(ethernet) = iface.hardware_addr() {
        mac[..6].copy_from_slice(&ethernet.0);
    }
    let mut hostname = [0; 16];
    hex(&mac, &mut hostname);

    loop {
        iface.wait_link_up().await;
        log_addresses(&iface);
        log_ports(&hostname);
        updater.confirm().await;

        // The addresses that come and go for as long as the link is up
        loop {
            let up = select(iface.wait_link_down(), iface.wait_config_up()).await;
            if let Either::First(()) = up {
                break;
            }
            log_addresses(&iface);
            let down = select(iface.wait_link_down(), iface.wait_config_down()).await;
            if let Either::First(()) = down {
                break;
            }
        }
    }
}

/// Log the addresses of `iface`.
fn log_addresses(iface: &Iface<'_>) {
    for addr in iface.ip_addrs() {
        info!("On the network: {}", addr.cidr);
    }
}

/// Log the host name (`hostname`, in hex) and the ports of the services.
fn log_ports(hostname: &[u8; 16]) {
    info!(
        "Host name {=str}.local; log on TCP {}, updates on TCP {}",
        core::str::from_utf8(hostname).unwrap_or("?"),
        logger::PORT,
        update::PORT
    );
    #[cfg(feature = "capture")]
    info!("Bus capture on TCP {}", crate::capture::PORT);
}

/// `bytes` in upper-case hex, as the Matter mDNS responder names the host.
fn hex(bytes: &[u8], out: &mut [u8]) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for (byte, [hi, lo]) in bytes.iter().zip(out.as_chunks_mut::<2>().0) {
        *hi = DIGITS[(byte >> 4) as usize];
        *lo = DIGITS[(byte & 0xf) as usize];
    }
}

#[cfg(feature = "openthread")]
mod ot {
    use core::net::Ipv6Addr;

    use defmt::info;
    use rs_matter_embassy::ot::OtStackId;
    use rs_matter_embassy::ot::openthread::OpenThread;
    use rs_matter_embassy::stack::net::NativeTask;

    use super::{hex, log_ports, serve};
    use crate::net::Ot;
    use crate::update::{Slots, Updater};

    pub(super) struct OtServices<S: Slots + 'static> {
        pub(super) updater: &'static Updater<S>,
    }

    impl<'a, S: Slots> NativeTask<'a> for OtServices<S> {
        type StackId = OtStackId;
        type Output = ();

        async fn run(self, ot: OpenThread<'a>) {
            serve(&Ot(ot.clone()), self.updater, announce(ot, self.updater)).await
        }
    }

    /// Log where the device can be reached whenever it joins the Thread network, and confirm a
    /// firmware on trial, which got there.
    async fn announce<S: Slots>(ot: OpenThread<'_>, updater: &Updater<S>) {
        // The SRP host name that rs-matter registers, which the border router publishes in
        // mDNS: the extended address
        let mut hostname = [0; 16];
        hex(&ot.ext_address().to_be_bytes(), &mut hostname);

        let mut attached = false;
        loop {
            if ot.device_role().is_connected() != attached {
                attached = !attached;
                if attached {
                    let mut addrs = [Ipv6Addr::UNSPECIFIED; 6];
                    let mut count = 0;
                    let _ = ot.ipv6_addrs(|addr| {
                        if let Some((addr, _)) = addr
                            && count < addrs.len()
                        {
                            addrs[count] = addr;
                            count += 1;
                        }
                        Ok(())
                    });
                    for addr in &addrs[..count] {
                        info!("On the Thread network: {}", addr);
                    }
                    log_ports(&hostname);
                    updater.confirm().await;
                }
            }
            ot.wait_changed().await;
        }
    }
}
