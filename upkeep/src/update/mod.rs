//! Firmware updates over the network (`upkeep update`).
//!
//! An update is a firmware image, signed (Ed25519, over its SHA-512) with the key that `upkeep
//! keygen` made, whose public half is built into the firmware. It arrives compressed (raw
//! deflate), whole, or as a delta against the image the device runs (bsdiff), which the device
//! applies as it arrives, reading the running image. It is written to the slot of the next
//! firmware while the running one keeps going, read back and checked; then the device restarts,
//! and the bootloader starts it. Where the slots are and what the image is depends on the
//! bootloader ([`Slots`]): [`EmbassyBoot`] (an image of the ACTIVE partition, swapped in by
//! embassy-boot), [`EspOta`] (an ESP app image, in the OTA slots of the ESP-IDF bootloader).
//!
//! The new firmware runs on trial: it confirms itself ([`Updater::confirm`]) once it is back on
//! the network, where the next update can reach it. If it crashes, hangs (the watchdog) or does
//! not get there within [`TRIAL_TIMEOUT`] ([`trial`], which [`watchdog::run`] runs), the device
//! restarts unconfirmed, and the previous firmware comes back.
//!
//! The protocol is that of [`upkeep_wire::update`], on TCP [`PORT`]: the device sends its
//! descriptor, the capacity of the slot, and what it runs ([`Running`]: the length and ID of its
//! image); the client the header and the payload; the device answers one line, `OK` or `ERR`
//! and why, and restarts after `OK`.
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
use upkeep_wire::update::{
    Encoding, HEADER_LEN, Header, ID_LEN, Id, Inflater, PatchError, Patcher, Running, Step,
};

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

/// The unit of writing and checking the image: a flash sector.
pub const CHUNK: usize = 4096;

/// The bytes of the payload taken from the connection at a time.
const INPUT: usize = 512;

/// The bytes of the base of a delta (the running image) read from the flash at a time.
const BASE: usize = 1024;

/// How long the client may go silent while sending the image.
const TIMEOUT: Duration = Duration::from_secs(20);

/// A buffer aligned for any flash driver.
#[repr(C, align(32))]
struct Aligned<const N: usize>([u8; N]);

/// What receiving an update works in, kept out of the futures as the socket buffers are: about
/// 20 KiB.
pub struct Work {
    /// The image, a flash sector at a time; then read back, to check it.
    image: Aligned<CHUNK>,
    /// The payload, as it arrives.
    input: [u8; INPUT],
    /// The running image, where a delta reads it.
    base: Aligned<BASE>,
    inflater: Inflater,
}

impl Work {
    pub const fn new() -> Self {
        Self {
            image: Aligned([0; CHUNK]),
            input: [0; INPUT],
            base: Aligned([0; BASE]),
            inflater: Inflater::new(),
        }
    }
}

impl Default for Work {
    fn default() -> Self {
        Self::new()
    }
}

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

/// The image the firmware runs from, as its [`Slots`] knows it.
pub struct RunningImage {
    /// Its bytes, from the start of its slot.
    pub len: usize,
    /// Its ID (see [`upkeep_wire::update`]), when its format carries one: the SHA-256 appended
    /// to an ESP app image. Without, the updater hashes the image.
    pub id: Option<Id>,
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

    /// The image of the running firmware, or `None` if it cannot tell (and logged why): what
    /// deltas apply to.
    async fn running(&mut self) -> Option<RunningImage>;

    /// Read the running image at `offset` into `buf`. `offset` and `buf.len()` are multiples
    /// of 4.
    async fn read_running(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), SlotError>;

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
    pub async fn serve<T: Tcp>(&self, tcp: &T, rx: &mut [u8], tx: &mut [u8], work: &mut Work) {
        let mut updated = false;
        // What the device runs: found out for the first client (hashing the image takes a few
        // seconds), and kept
        let mut known: Option<Option<Running>> = None;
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
                let running = match known {
                    Some(running) => running,
                    None => *known.insert(self.running(&mut work.image.0).await),
                };
                if socket
                    .write_all(&Running::encode(running.as_ref()))
                    .await
                    .is_err()
                {
                    return (End::Abort, true);
                }

                let result = self.receive(socket, work, running).await;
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

    /// What the device runs: the length and ID of its image, hashed into `buf` unless its
    /// [`Slots`] knows the ID.
    async fn running(&self, buf: &mut [u8; CHUNK]) -> Option<Running> {
        let mut slots = self.slots.lock().await;
        let RunningImage { len, id } = slots.running().await?;
        let id = match id {
            Some(id) => id,
            None => {
                let mut digest = Sha512::new();
                for offset in (0..len).step_by(CHUNK) {
                    let n = (len - offset).min(CHUNK);
                    slots
                        .read_running(offset, &mut buf[..n.next_multiple_of(4)])
                        .await
                        .ok()?;
                    digest.update(&buf[..n]);
                }
                let mut id = [0; ID_LEN];
                id.copy_from_slice(&digest.finalize()[..ID_LEN]);
                id
            }
        };
        let len = u32::try_from(len).ok()?;
        info!(
            "update: running an image of {} bytes, ID {=[u8]:x}…",
            len,
            &id[..8]
        );
        Some(Running { len, id })
    }

    async fn receive<R: Read>(
        &self,
        socket: &mut R,
        work: &mut Work,
        running: Option<Running>,
    ) -> Result<(), Failed> {
        let mut header = [0; HEADER_LEN];
        read_exact(socket, &mut header)
            .await
            .map_err(|_| Failed("ERR incomplete header"))?;
        let Header {
            len,
            signature,
            encoding,
            payload_len,
        } = Header::decode(&header).ok_or(Failed("ERR not an update"))?;
        let len = len as usize;
        let mut slots = self.slots.lock().await;
        let slots = &mut *slots;
        if len == 0 || len > slots.capacity().await {
            return Err(Failed("ERR the image does not fit the firmware slot"));
        }
        if !CONFIRMED.load(Ordering::Relaxed) {
            return Err(Failed(
                "ERR the running firmware is on trial: it must confirm itself first",
            ));
        }
        let base_len = match encoding {
            Encoding::Image => None,
            Encoding::Delta { base } => match running {
                Some(running) if running.id == base => Some(running.len as usize),
                _ => {
                    return Err(Failed(
                        "ERR the delta is not from the firmware this device runs",
                    ));
                }
            },
        };
        if payload_len == 0 {
            return Err(Failed("ERR no payload"));
        }

        match base_len {
            None => info!(
                "update: receiving an image of {} bytes, compressed to {}",
                len, payload_len
            ),
            Some(_) => info!(
                "update: receiving an image of {} bytes, as a delta of {} from the running one",
                len, payload_len
            ),
        }
        let Work {
            image,
            input,
            base,
            inflater,
        } = work;
        let (chunk, base) = (&mut image.0, &mut base.0);
        inflater.reset();
        let mut patcher = base_len.map(|base_len| Patcher::new(base_len, len));
        let mut writer = Writer {
            len,
            offset: 0,
            fill: 0,
        };
        let mut cache = BaseCache {
            start: 0,
            end: 0,
            len: base_len.unwrap_or(0),
        };
        let mut left = payload_len as usize;
        while left > 0 {
            let n = read_some(socket, &mut input[..left.min(INPUT)])
                .await
                .map_err(|_| Failed("ERR incomplete payload"))?;
            left -= n;
            let mut data = &input[..n];
            loop {
                let before = data.len();
                let mut out = inflater
                    .inflate(&mut data, left > 0)
                    .map_err(|_| Failed("ERR bad payload: not deflate, or not all of it"))?;
                let progressed = !out.is_empty() || data.len() != before;
                match &mut patcher {
                    None => writer.copy(slots, chunk, out).await?,
                    Some(patcher) => loop {
                        match patcher.step(&mut out).map_err(bad_delta)? {
                            Step::More => break,
                            Step::Copy(bytes) => writer.copy(slots, chunk, bytes).await?,
                            Step::Mix { base: at, diff } => {
                                writer.mix(slots, chunk, &mut cache, base, at, diff).await?
                            }
                        }
                    },
                }
                // Once the stream ended, more of it fails the next call
                if !progressed {
                    break;
                }
            }
        }
        if !inflater.done() {
            return Err(Failed("ERR bad payload: the deflate stream does not end"));
        }
        if let Some(patcher) = &patcher {
            patcher.finish().map_err(bad_delta)?;
        }
        writer.finish(slots, chunk).await?;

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
            .map_err(|_| match base_len {
                None => Failed("ERR bad signature: not signed with the key of this device"),
                Some(_) => Failed(
                    "ERR bad signature: not signed with the key of this device, or the running \
                     firmware is damaged (send the whole image)",
                ),
            })?;

        slots
            .activate()
            .await
            .map_err(|_| Failed("ERR cannot mark the update for the bootloader"))
    }
}

fn bad_delta(e: PatchError) -> Failed {
    Failed(match e {
        PatchError::Base => "ERR bad delta: it reads outside the running firmware",
        PatchError::TooLong => "ERR bad delta: it makes more than the image",
        PatchError::Truncated => "ERR bad delta: it ends early",
    })
}

/// The image as it is made, written to the next slot a [`CHUNK`] at a time.
struct Writer {
    /// The bytes of the image.
    len: usize,
    /// Where the chunk goes in the slot.
    offset: usize,
    /// The bytes of the chunk made.
    fill: usize,
}

impl Writer {
    /// Room in `chunk` for up to `n` more bytes of the image.
    fn room<'c>(&self, chunk: &'c mut [u8; CHUNK], n: usize) -> Result<&'c mut [u8], Failed> {
        let n = n.min(CHUNK - self.fill);
        if self.offset + self.fill + n > self.len {
            return Err(Failed("ERR bad payload: it makes more than the image"));
        }
        Ok(&mut chunk[self.fill..self.fill + n])
    }

    /// `n` bytes of the room were made: write the chunk when full.
    async fn made<S: Slots>(
        &mut self,
        slots: &mut S,
        chunk: &[u8; CHUNK],
        n: usize,
    ) -> Result<(), Failed> {
        self.fill += n;
        if self.fill == CHUNK {
            write(slots, self.offset, chunk).await?;
            self.offset += CHUNK;
            self.fill = 0;
        }
        Ok(())
    }

    async fn copy<S: Slots>(
        &mut self,
        slots: &mut S,
        chunk: &mut [u8; CHUNK],
        mut bytes: &[u8],
    ) -> Result<(), Failed> {
        while !bytes.is_empty() {
            let room = self.room(chunk, bytes.len())?;
            let n = room.len();
            room.copy_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            self.made(slots, chunk, n).await?;
        }
        Ok(())
    }

    /// `diff` added to the running image from `at` on.
    async fn mix<S: Slots>(
        &mut self,
        slots: &mut S,
        chunk: &mut [u8; CHUNK],
        cache: &mut BaseCache,
        buf: &mut [u8; BASE],
        mut at: usize,
        mut diff: &[u8],
    ) -> Result<(), Failed> {
        while !diff.is_empty() {
            let base = cache.read(slots, buf, at).await?;
            let room = self.room(chunk, diff.len().min(base.len()))?;
            let n = room.len();
            for ((out, d), b) in room.iter_mut().zip(diff).zip(base) {
                *out = d.wrapping_add(*b);
            }
            diff = &diff[n..];
            at += n;
            self.made(slots, chunk, n).await?;
        }
        Ok(())
    }

    /// The payload ended: write the rest, padded with erased flash to a word.
    async fn finish<S: Slots>(self, slots: &mut S, chunk: &mut [u8; CHUNK]) -> Result<(), Failed> {
        if self.offset + self.fill != self.len {
            return Err(Failed("ERR bad payload: it makes less than the image"));
        }
        if self.fill > 0 {
            let padded = self.fill.next_multiple_of(4);
            chunk[self.fill..padded].fill(0xFF);
            write(slots, self.offset, &chunk[..padded]).await?;
        }
        Ok(())
    }
}

async fn write<S: Slots>(slots: &mut S, offset: usize, data: &[u8]) -> Result<(), Failed> {
    slots
        .write(offset, data)
        .await
        .map_err(|_| Failed("ERR cannot write the flash"))
}

/// The bytes of the running image in the base buffer: `start..end`, of the `len` it has.
struct BaseCache {
    start: usize,
    end: usize,
    len: usize,
}

impl BaseCache {
    /// The running image from `at` on (some of it), read into `buf` unless it is there.
    async fn read<'b, S: Slots>(
        &mut self,
        slots: &mut S,
        buf: &'b mut [u8; BASE],
        at: usize,
    ) -> Result<&'b [u8], Failed> {
        if !(self.start..self.end).contains(&at) {
            // Whole words, within the image (rounded up to a word)
            self.start = at & !3;
            self.end = (self.start + BASE).min(self.len.next_multiple_of(4));
            if self.start >= self.end {
                return Err(Failed(
                    "ERR bad delta: it reads outside the running firmware",
                ));
            }
            slots
                .read_running(self.start, &mut buf[..self.end - self.start])
                .await
                .map_err(|_| Failed("ERR cannot read the running firmware"))?;
        }
        Ok(&buf[at - self.start..self.end - self.start])
    }
}

/// Fill `buf` from `socket`, unless the client goes silent for [`TIMEOUT`].
async fn read_exact<R: Read>(socket: &mut R, buf: &mut [u8]) -> Result<(), ()> {
    match with_timeout(TIMEOUT, socket.read_exact(buf)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

/// Read what `socket` has, up to `buf.len()` bytes, unless the client goes silent for
/// [`TIMEOUT`] or is gone.
async fn read_some<R: Read>(socket: &mut R, buf: &mut [u8]) -> Result<usize, ()> {
    match with_timeout(TIMEOUT, socket.read(buf)).await {
        Ok(Ok(n)) if n > 0 => Ok(n),
        _ => Err(()),
    }
}

/// Why an update failed: the reply to the client.
struct Failed(&'static str);
