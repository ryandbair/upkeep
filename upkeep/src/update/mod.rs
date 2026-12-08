//! Firmware updates over the network (`upkeep update`).
//!
//! An update is a firmware image, signed (Ed25519, over its SHA-512) with the key that `upkeep
//! keygen` made, whose public half is built into the firmware. It is written to the slot of the
//! next firmware while the running one keeps going, read back and checked; then the device
//! restarts, and the bootloader starts it. Where the slot is and what the image is depends on the
//! bootloader ([`Slots`]): [`EmbassyBoot`] (an image of the ACTIVE partition, swapped in by
//! embassy-boot), [`EspOta`] (an ESP app image, in the OTA slots of the ESP-IDF bootloader).
//!
//! The new firmware runs on trial: it confirms itself ([`Updater::confirm`]) once it is back on
//! the network, where the next update can reach it. If it crashes, hangs (the watchdog) or does
//! not get there within [`TRIAL_TIMEOUT`] ([`trial`], which [`watchdog::run`] runs), the device
//! restarts unconfirmed, and the previous firmware comes back.
//!
//! The protocol is that of [`upkeep_wire::update`], on TCP [`PORT`]: the device sends its
//! descriptor and the capacity of the slot, the client the header and the image; the device
//! answers one line, `OK` or `ERR` and why, and restarts after `OK`.
//!
//! [`watchdog::run`]: crate::watchdog::run

use core::sync::atomic::{AtomicBool, Ordering};

use defmt::{error, info, warn};
use embassy_crypto::Sha512;
use embassy_crypto::ed25519::{Signature, VerifyingKey};
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::{Duration, Timer, with_timeout};
use embedded_io_async::{Read, Write as _};
use upkeep_wire::update::{HEADER_LEN, Header};

use crate::net::{Buffers, End, Tcp};

pub use upkeep_wire::update::PORT;

#[cfg(feature = "embassy-boot")]
mod embassy_boot;
#[cfg(feature = "esp")]
mod esp_ota;

#[cfg(feature = "embassy-boot")]
pub use embassy_boot::EmbassyBoot;
#[cfg(feature = "esp")]
pub use esp_ota::EspOta;

/// How long a new firmware has to get on the network and confirm itself.
pub const TRIAL_TIMEOUT: Duration = Duration::from_secs(300);

/// The unit of receiving and checking the image: a flash sector.
pub const CHUNK: usize = 4096;

/// How long the client may go silent while sending the image.
const TIMEOUT: Duration = Duration::from_secs(20);

/// A buffer of a [`CHUNK`], aligned for any flash driver.
#[repr(C, align(32))]
pub struct Chunk(pub [u8; CHUNK]);

/// Set once the running firmware is confirmed.
static CONFIRMED: AtomicBool = AtomicBool::new(false);

/// How the running firmware was booted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, defmt::Format)]
pub enum Boot {
    /// As usual: a confirmed firmware.
    Confirmed,
    /// A new firmware, on trial until it confirms itself.
    Trial,
    /// The previous firmware, back after a new one failed.
    RolledBack,
}

/// Where updates go, and how the bootloader is told about them.
///
/// The image is written in order, from offset 0, in [`CHUNK`]s (the last one shorter, padded
/// with `0xFF` to a multiple of 4); a [`Slots`] erases what it writes over. Failures are logged
/// by the implementation.
#[allow(async_fn_in_trait)]
pub trait Slots {
    /// The largest image the next slot takes.
    async fn capacity(&mut self) -> usize;

    /// How the running firmware was booted, from the state the bootloader left. May restart the
    /// device, to roll back a firmware that failed its trial.
    async fn boot(&mut self) -> Boot;

    /// Write `data` at `offset` in the next slot.
    async fn write(&mut self, offset: usize, data: &[u8]) -> Result<(), SlotError>;

    /// Read the next slot at `offset` into `buf`. `offset` and `buf.len()` are multiples of 4.
    async fn read(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), SlotError>;

    /// Have the bootloader start the next slot, on trial, at the next boot.
    async fn activate(&mut self) -> Result<(), SlotError>;

    /// Keep the running firmware for good.
    async fn confirm(&mut self) -> Result<(), SlotError>;
}

/// A [`Slots`] operation failed (and was logged).
#[derive(Clone, Copy, Debug, defmt::Format)]
pub struct SlotError;

/// Restart unconfirmed, for the previous firmware to come back, if the running firmware does
/// not confirm itself within [`TRIAL_TIMEOUT`] of starting this: a firmware on trial, or one
/// that has not checked how it was booted ([`Updater::boot_state`]) by then. [`watchdog::run`]
/// runs it.
///
/// [`watchdog::run`]: crate::watchdog::run
pub async fn trial() -> ! {
    Timer::after(TRIAL_TIMEOUT).await;
    if !CONFIRMED.load(Ordering::Relaxed) {
        error!("update: the new firmware did not get on the network; rolling back");
        Timer::after_millis(100).await;
        crate::restart()
    }
    core::future::pending().await
}

/// Updates of the firmware, into `S`.
pub struct Updater<S: Slots> {
    slots: Mutex<NoopRawMutex, S>,
    public_key: &'static [u8; 32],
}

impl<S: Slots> Updater<S> {
    /// Updates into `slots`, signed with `public_key`'s private half.
    pub const fn new(slots: S, public_key: &'static [u8; 32]) -> Self {
        Self {
            slots: Mutex::new(slots),
            public_key,
        }
    }

    /// Check how this firmware was booted: [`Boot::Trial`] means on trial.
    pub async fn boot_state(&self) -> Boot {
        let boot = self.slots.lock().await.boot().await;
        match boot {
            Boot::Trial => warn!("update: running a new firmware on trial"),
            Boot::RolledBack => warn!("update: the last update failed, and was rolled back"),
            Boot::Confirmed => {}
        }
        if boot != Boot::Trial {
            CONFIRMED.store(true, Ordering::Relaxed);
        }

        boot
    }

    /// Confirm the running firmware, if it is on trial.
    pub async fn confirm(&self) {
        if CONFIRMED.load(Ordering::Relaxed) {
            return;
        }

        if self.slots.lock().await.confirm().await.is_ok() {
            CONFIRMED.store(true, Ordering::Relaxed);
            info!("update: the new firmware is confirmed");
        }
    }

    /// Serve updates on [`PORT`]; restarts into an update once it is in. Returns if the stack
    /// has no TCP listener or socket for it.
    pub async fn serve<T: Tcp>(&self, tcp: &T, rx: &mut [u8], tx: &mut [u8], chunk: &mut Chunk) {
        let mut updated = false;
        tcp.serve(
            "update",
            PORT,
            TIMEOUT,
            false,
            Buffers { rx, tx },
            async |socket, peer| {
                info!("update: client {} connected", peer);

                if socket.write_all(crate::descriptor()).await.is_err() {
                    return (End::Abort, true);
                }
                let capacity = self.slots.lock().await.capacity().await;
                let capacity = u32::try_from(capacity).unwrap_or(u32::MAX);
                if socket.write_all(&capacity.to_le_bytes()).await.is_err() {
                    return (End::Abort, true);
                }

                let result = self.receive(socket, &mut chunk.0).await;
                let reply = match &result {
                    Ok(()) => "OK",
                    Err(Failed(why)) => {
                        warn!("update: failed: {=str}", why);
                        why
                    }
                };
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.write_all(b"\n").await;

                updated = result.is_ok();
                (End::Close, !updated)
            },
        )
        .await;

        if updated {
            info!("update: restarting into the new firmware");
            // Let the reply and the log go out
            Timer::after_millis(500).await;
            crate::restart()
        }
    }

    async fn receive<R: Read>(
        &self,
        socket: &mut R,
        chunk: &mut [u8; CHUNK],
    ) -> Result<(), Failed> {
        let mut header = [0; HEADER_LEN];
        read_exact(socket, &mut header)
            .await
            .map_err(|_| Failed("ERR incomplete header"))?;
        let Header { len, signature } =
            Header::decode(&header).ok_or(Failed("ERR not an update"))?;
        let len = len as usize;
        let mut slots = self.slots.lock().await;
        if len == 0 || len > slots.capacity().await {
            return Err(Failed("ERR the image does not fit the firmware slot"));
        }
        if !CONFIRMED.load(Ordering::Relaxed) {
            return Err(Failed(
                "ERR the running firmware is on trial: it must confirm itself first",
            ));
        }

        info!("update: receiving {} bytes", len);
        let mut offset = 0;
        while offset < len {
            let n = (len - offset).min(CHUNK);
            read_exact(socket, &mut chunk[..n])
                .await
                .map_err(|_| Failed("ERR incomplete image"))?;
            // Flash is written in words; erased flash reads 0xFF
            let padded = n.next_multiple_of(4);
            chunk[n..padded].fill(0xFF);
            slots
                .write(offset, &chunk[..padded])
                .await
                .map_err(|_| Failed("ERR cannot write the flash"))?;
            offset += n;
        }

        // What is in the flash is what the bootloader starts: check that
        info!("update: checking the signature");
        let mut digest = Sha512::new();
        for offset in (0..len).step_by(CHUNK) {
            let n = (len - offset).min(CHUNK);
            slots
                .read(offset, &mut chunk[..n.next_multiple_of(4)])
                .await
                .map_err(|_| Failed("ERR cannot check the image"))?;
            digest.update(&chunk[..n]);
        }
        VerifyingKey::from_bytes(self.public_key)
            .verify(&digest.finalize(), &Signature::from_bytes(&signature))
            .map_err(|_| Failed("ERR bad signature: not signed with the key of this device"))?;

        slots
            .activate()
            .await
            .map_err(|_| Failed("ERR cannot mark the update for the bootloader"))
    }
}

/// Fill `buf` from `socket`, unless the client goes silent for [`TIMEOUT`].
async fn read_exact<R: Read>(socket: &mut R, buf: &mut [u8]) -> Result<(), ()> {
    match with_timeout(TIMEOUT, socket.read_exact(buf)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

/// Why an update failed: the reply to the client.
struct Failed(&'static str);
