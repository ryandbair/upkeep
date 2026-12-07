//! What the device serves next to Matter, on its own TCP ports: the log ([`logger::serve`]),
//! firmware updates ([`Updater::serve`]) and the bus capture ([`capture::serve`]). They run as
//! the user task of the Matter stack, on its `embassy-net` stack, which is the native stack of
//! rs-matter-embassy's Wi-Fi and Ethernet.

use core::future::pending;

use defmt::info;
use embassy_boot::AlignedBuffer;
use embassy_futures::join::join4;
use embassy_net::iface::Iface;
use embassy_net::wire::HardwareAddress;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embedded_storage_async::nor_flash::NorFlash;
use rs_matter_embassy::enet::EnetStackId;
use rs_matter_embassy::matter::dm::clusters::gen_diag::NetifDiag;
use rs_matter_embassy::matter::dm::networks::NetChangeNotif;
use rs_matter_embassy::matter::error::Error;
use rs_matter_embassy::stack::UserTask;
use rs_matter_embassy::stack::net::{NativeTask, NetStack};

use crate::update::{self, Updater};
use crate::{capture, logger};

/// The socket buffers, kept out of the futures (which live in the bump arena of the stack).
struct Buffers {
    log_rx: [u8; 64],
    log_tx: [u8; 2048],
    update_rx: [u8; update::CHUNK],
    update_tx: [u8; 64],
    chunk: AlignedBuffer<{ update::CHUNK }>,
    capture_rx: [u8; 64],
    capture_tx: [u8; 1536],
}

/// The stack runs the user task once per phase (commissioning, operational), one at a time.
static BUFFERS: Mutex<CriticalSectionRawMutex, Buffers> = Mutex::new(Buffers {
    log_rx: [0; 64],
    log_tx: [0; 2048],
    update_rx: [0; update::CHUNK],
    update_tx: [0; 64],
    chunk: AlignedBuffer([0; update::CHUNK]),
    capture_rx: [0; 64],
    capture_tx: [0; 1536],
});

/// The user task of the Matter stack (its `RunOptions`), serving the log, updates and the
/// capture.
pub struct Services<F: NorFlash + 'static> {
    pub updater: &'static Updater<F>,
}

impl<F: NorFlash> UserTask for Services<F> {
    async fn run<S, N>(&mut self, net_stack: S, _netif: N) -> Result<(), Error>
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
    {
        net_stack
            .run_native(Native {
                updater: self.updater,
            })
            .await;
        // Not an `embassy-net` stack (Thread): nothing to serve on
        pending().await
    }
}

struct Native<F: NorFlash + 'static> {
    updater: &'static Updater<F>,
}

impl<'a, F: NorFlash> NativeTask<'a> for Native<F> {
    type StackId = EnetStackId;
    type Output = ();

    async fn run(self, iface: Iface<'a>) {
        let mut buffers = BUFFERS.lock().await;
        let Buffers {
            log_rx,
            log_tx,
            update_rx,
            update_tx,
            chunk,
            capture_rx,
            capture_tx,
        } = &mut *buffers;
        let stack = iface.stack();

        join4(
            announce(iface, self.updater),
            logger::serve(stack, log_rx, log_tx),
            self.updater.serve(stack, update_rx, update_tx, chunk),
            capture::serve(stack, capture_rx, capture_tx),
        )
        .await;
        // The servers only stop if the stack lacks sockets; Matter keeps running
        pending().await
    }
}

/// Log where the device can be reached whenever it gets on the network, and confirm a firmware
/// on trial, which got there.
async fn announce<F: NorFlash>(iface: Iface<'_>, updater: &Updater<F>) {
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
    let hostname = core::str::from_utf8(&hostname).unwrap_or("?");

    loop {
        iface.wait_config_v4_up().await;
        for addr in iface.ip_addrs() {
            info!("On the network: {}", addr.cidr);
        }
        info!(
            "Host name {=str}.local; log on TCP {}, updates on TCP {}, capture on TCP {}",
            hostname,
            logger::PORT,
            update::PORT,
            capture::PORT
        );
        updater.confirm().await;

        iface.wait_config_v4_down().await;
    }
}

/// `bytes` in upper-case hex, as the Matter mDNS responder names the host.
fn hex(bytes: &[u8], out: &mut [u8]) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for (byte, [hi, lo]) in bytes.iter().zip(out.as_chunks_mut::<2>().0) {
        *hi = DIGITS[(byte >> 4) as usize];
        *lo = DIGITS[(byte & 0xf) as usize];
    }
}
