//! Firmware updates over the network (`upkeep update`), for an embassy-boot bootloader.
//!
//! An update is an image of the ACTIVE partition, signed (Ed25519, over its SHA-512) with the key
//! that `upkeep keygen` made, whose public half is built into the firmware. It is written to the
//! DFU partition, and checked, while the firmware keeps running; then the device restarts, and
//! the bootloader swaps it in.
//!
//! The new firmware runs on trial: it confirms itself ([`Updater::confirm`]) once it is back on
//! the network, where the next update can reach it. If it crashes, hangs (the watchdog) or does
//! not get there within [`TRIAL_TIMEOUT`] ([`trial`]), the device restarts unconfirmed, and the
//! bootloader swaps the previous firmware back in.
//!
//! The partitions come from the linker script (`__bootloader_dfu_start` etc., which embassy-boot
//! reads, and `__bootloader_active_start`/`_end`).
//!
//! The protocol, on TCP [`PORT`]: the client sends [`MAGIC`], the image length (u32,
//! little-endian), the signature (64 bytes) and the image; the device answers one line, `OK` or
//! `ERR` and why, and restarts after `OK`.

use core::sync::atomic::{AtomicBool, Ordering};

use defmt::{error, info, warn};
use embassy_boot::{AlignedBuffer, FirmwareUpdater, FirmwareUpdaterConfig, FirmwareUpdaterError};
use embassy_crypto::Sha512;
use embassy_crypto::ed25519::VerifyingKey;
use embassy_embedded_hal::flash::partition::Partition;
use embassy_net::Stack;
use embassy_net::tcp::{TcpListener, TcpSocket};
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::{Duration, Timer};
use embedded_io_async::{Read as _, Write as _};
use embedded_storage_async::nor_flash::NorFlash;

pub use embassy_boot::State;

/// The TCP port of the update server.
pub const PORT: u16 = 19022;

/// What an update starts with: protocol version 1.
pub const MAGIC: [u8; 4] = *b"FJU1";

/// How long a new firmware has to get on the network and confirm itself.
pub const TRIAL_TIMEOUT: Duration = Duration::from_secs(300);

/// The unit of receiving and checking the image.
pub const CHUNK: usize = 4096;

/// Set once the running firmware is confirmed.
static CONFIRMED: AtomicBool = AtomicBool::new(false);

/// Restart unconfirmed, for the bootloader to roll back, if a firmware on trial does not
/// confirm itself within [`TRIAL_TIMEOUT`]. For the firmware to run when
/// [`Updater::boot_state`] says [`State::Swap`].
pub async fn trial() {
    Timer::after(TRIAL_TIMEOUT).await;
    if !CONFIRMED.load(Ordering::Relaxed) {
        error!("update: the new firmware did not get on the network; rolling back");
        Timer::after_millis(100).await;
        crate::restart()
    }
}

/// Updates of the firmware in a `flash`, which the firmware shares with its other users (the
/// Matter store, say).
pub struct Updater<F: NorFlash + 'static> {
    flash: &'static Mutex<NoopRawMutex, F>,
    public_key: &'static [u8; 32],
}

impl<F: NorFlash> Updater<F> {
    /// Updates signed with `public_key`'s private half.
    pub const fn new(
        flash: &'static Mutex<NoopRawMutex, F>,
        public_key: &'static [u8; 32],
    ) -> Self {
        Self { flash, public_key }
    }

    /// Check how this firmware was booted: [`State::Swap`] means on trial.
    pub async fn boot_state(&self) -> State {
        let mut state = StateBuffer::new();
        let state = match self.updater(&mut state).get_state().await {
            Ok(state) => state,
            Err(e) => {
                error!("update: cannot read the boot state: {}", e);
                State::Boot
            }
        };

        if state == State::Swap {
            warn!("update: running a new firmware on trial");
        } else {
            if state == State::Revert {
                warn!("update: the last update failed, and was rolled back");
            }
            CONFIRMED.store(true, Ordering::Relaxed);
        }

        state
    }

    /// Confirm the running firmware, if it is on trial.
    pub async fn confirm(&self) {
        if CONFIRMED.load(Ordering::Relaxed) {
            return;
        }

        let mut state = StateBuffer::new();
        match self.updater(&mut state).mark_booted().await {
            Ok(()) => {
                CONFIRMED.store(true, Ordering::Relaxed);
                info!("update: the new firmware is confirmed");
            }
            Err(e) => error!("update: cannot confirm the firmware: {}", e),
        }
    }

    /// Serve updates on [`PORT`]. Returns if the stack has no TCP listener or socket for it.
    pub async fn serve(
        &self,
        stack: Stack<'_>,
        rx: &mut [u8],
        tx: &mut [u8],
        chunk: &mut AlignedBuffer<CHUNK>,
    ) {
        let Ok(mut listener) = TcpListener::new(stack) else {
            warn!("update: no TCP listener left");
            return;
        };
        if let Err(e) = listener.listen(PORT) {
            warn!("update: cannot listen: {}", e);
            return;
        }

        loop {
            let Ok(token) = listener.accept().await else {
                return;
            };
            let Ok(mut socket) = TcpSocket::new(stack, &mut *rx, &mut *tx) else {
                warn!("update: no TCP socket left");
                return;
            };
            socket.set_timeout(Some(Duration::from_secs(20)));
            if socket.accept(token).await.is_err() {
                continue;
            }
            info!("update: client {} connected", socket.remote_addr());

            let result = self.receive(&mut socket, &mut chunk.0).await;
            let reply = match &result {
                Ok(()) => "OK",
                Err(Failed(why)) => {
                    warn!("update: failed: {=str}", why);
                    why
                }
            };
            let _ = socket.write_all(reply.as_bytes()).await;
            let _ = socket.write_all(b"\n").await;
            socket.close();
            let _ = socket.flush().await;

            if result.is_ok() {
                info!("update: restarting into the new firmware");
                // Let the reply and the log go out
                Timer::after_millis(500).await;
                crate::restart()
            }
        }
    }

    async fn receive(
        &self,
        socket: &mut TcpSocket<'_, '_>,
        chunk: &mut [u8; CHUNK],
    ) -> Result<(), Failed> {
        let mut header = [0; 4 + 4 + 64];
        socket
            .read_exact(&mut header)
            .await
            .map_err(|_| Failed("ERR incomplete header"))?;
        let (magic, rest) = header.split_at(4);
        let (len, signature) = rest.split_at(4);
        if magic != MAGIC {
            return Err(Failed("ERR not an update (or another protocol version)"));
        }
        let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]);
        if len == 0 || len as usize > active_len() {
            return Err(Failed("ERR the image does not fit the ACTIVE partition"));
        }
        if !CONFIRMED.load(Ordering::Relaxed) {
            return Err(Failed(
                "ERR the running firmware is on trial: it must confirm itself first",
            ));
        }

        let mut state = StateBuffer::new();
        let mut updater = self.updater(&mut state);

        info!("update: receiving {} bytes", len);
        let mut offset = 0;
        while offset < len as usize {
            let n = (len as usize - offset).min(CHUNK);
            socket
                .read_exact(&mut chunk[..n])
                .await
                .map_err(|_| Failed("ERR incomplete image"))?;
            updater
                .write_firmware(offset, &chunk[..n])
                .await
                .map_err(|_| Failed("ERR cannot write the flash"))?;
            offset += n;
        }

        info!("update: checking the signature");
        updater
            .verify_and_mark_updated::<Sha512, VerifyingKey>(self.public_key, signature, chunk, len)
            .await
            .map_err(|e| match e {
                FirmwareUpdaterError::Signature(_) => {
                    Failed("ERR bad signature: not signed with the key of this device")
                }
                _ => Failed("ERR cannot check the image"),
            })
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

/// Why an update failed: the reply to the client.
struct Failed(&'static str);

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

/// The size of the ACTIVE partition, which an image must fit.
fn active_len() -> usize {
    unsafe extern "C" {
        static __bootloader_active_start: u32;
        static __bootloader_active_end: u32;
    }
    // The addresses of these symbols are the values
    (&raw const __bootloader_active_end) as usize - (&raw const __bootloader_active_start) as usize
}
