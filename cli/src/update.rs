//! `upkeep update`: sign a firmware build, and send it to the device (`upkeep_wire::update`).
//!
//! From protocol version 3 the image goes compressed (raw deflate), whole, or as a delta (bsdiff)
//! from the image the device runs, when the tool has that image: whichever is smaller. The tool
//! keeps every image it sends ([`Store`]), by ID, for the deltas of the updates after; `--base`
//! gives it the build a device runs that it did not send (one flashed by wire).

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{Signer, SigningKey};
use flate2::{Compress, Compression, FlushCompress, Status};
use sha2::{Digest, Sha512};
use upkeep_wire::update::{
    self as update_wire, Encoding, Header, HeaderV2, Id, Running, WINDOW_BITS,
};

use crate::boards::Scheme;
use crate::firmware::{self, Firmware};
use crate::{Unreachable, check_product, connect_service, hex};

/// From what share of the device's update slot (%) an update says the slot is nearly full.
const NEARLY_FULL: usize = 90;

pub struct Options {
    pub firmware: Firmware,
    /// Where `update.key` is.
    pub keys: PathBuf,
    /// Send a build of another product than the device runs.
    pub force: bool,
    /// Send the whole image, not a delta.
    pub full: bool,
    /// The build the device runs, if the store does not have its image.
    pub base: Option<PathBuf>,
    /// Where the store is, if not where it usually is.
    pub images: Option<PathBuf>,
}

pub fn update(host: &str, options: Options) -> Result<()> {
    let Options {
        firmware,
        keys,
        force,
        full,
        base,
        images,
    } = options;
    let key_path = keys.join("update.key");
    let seed: [u8; 32] = fs::read(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} is not a key", key_path.display()))?;

    let (mut device, descriptor) =
        connect_service(host, update_wire::PORT).map_err(Unreachable::into_error)?;
    ensure!(
        descriptor.board == firmware.descriptor.board,
        "{host} is a {}, and {} a build for the {}",
        firmware::board(&descriptor)?.name,
        firmware.path.display(),
        firmware.spec.name
    );
    check_product(host, &descriptor, &firmware, force)?;
    // How large an image the device takes (it says from version 2 on)
    let capacity = if descriptor.version >= 2 {
        let mut bytes = [0; update_wire::CAPACITY_LEN];
        device.set_read_timeout(Some(Duration::from_secs(10)))?;
        device
            .read_exact(&mut bytes)
            .context("the device did not say how large its update slot is")?;
        Some(u32::from_le_bytes(bytes) as usize)
    } else {
        None
    };
    // What it runs (from version 3 on), which a delta starts from
    let running = if descriptor.version >= 3 {
        let mut bytes = [0; Running::LEN];
        // The first client waits for the device to hash its image
        device.set_read_timeout(Some(Duration::from_secs(60)))?;
        device
            .read_exact(&mut bytes)
            .context("the device did not say what it runs")?;
        Running::decode(&bytes)
    } else {
        None
    };

    let image = firmware.image()?;
    let digest = Sha512::digest(&image);
    let signature = SigningKey::from_bytes(&seed).sign(&digest);
    let digest = hex(&digest[..8]);
    match capacity {
        Some(capacity) => {
            ensure!(
                image.len() <= capacity,
                "the image ({} KiB) does not fit the update slot of {host} ({} KiB): the \
                 firmware must shrink",
                kib(image.len()),
                kib(capacity)
            );
            let share = image.len() * 100 / capacity;
            println!(
                "Image: {} KiB, {share} % of the {} KiB update slot, SHA-512 {digest}…",
                kib(image.len()),
                kib(capacity)
            );
            if share >= NEARLY_FULL {
                eprintln!(
                    "Warning: the update slot is nearly full: {} KiB left for the firmware to \
                     grow. Make it smaller, or plan a larger slot (a new partition layout, \
                     installed by wire).",
                    (capacity - image.len()) / 1024
                );
            }
        }
        None => println!("Image: {} KiB, SHA-512 {digest}…", kib(image.len())),
    }

    // Kept for the deltas of the next updates
    let store = Store::new(images)?;
    let id = firmware::image_id(&firmware.spec.scheme, &image)?;
    if let Err(e) = store.save(&id, &image) {
        eprintln!(
            "Warning: cannot keep the image in {}, for the deltas of the next updates: {e:#}",
            store.dir.display()
        );
    }

    let len = image.len().try_into().context("the image is too large")?;
    let signature = signature.to_bytes();
    if descriptor.version < 3 {
        device.write_all(&HeaderV2 { len, signature }.encode())?;
        send(&mut device, &image)?;
    } else {
        let whole = deflate(&image);
        let base = if full {
            Err("--full".to_owned())
        } else {
            base_image(
                running.as_ref(),
                base.as_deref(),
                &store,
                &firmware.spec.scheme,
            )?
        };
        let delta = base.map(|base| (delta(&base, &image), running.unwrap().id));
        let (encoding, payload) = match delta {
            Ok((delta, base)) if delta.len() < whole.len() => {
                println!(
                    "Sending a delta from the running firmware (image {}…): {} KiB, where the \
                     whole image takes {} KiB",
                    hex(&base[..4]),
                    kib(delta.len()),
                    kib(whole.len())
                );
                (Encoding::Delta { base }, delta)
            }
            Ok((delta, _)) => {
                println!(
                    "Sending the whole image, compressed: {} KiB (a delta takes {} KiB)",
                    kib(whole.len()),
                    kib(delta.len())
                );
                (Encoding::Image, whole)
            }
            Err(why) => {
                println!(
                    "Sending the whole image, compressed: {} KiB ({why})",
                    kib(whole.len())
                );
                (Encoding::Image, whole)
            }
        };
        let header = Header {
            len,
            signature,
            encoding,
            payload_len: payload
                .len()
                .try_into()
                .context("the payload is too large")?,
        };
        device.write_all(&header.encode())?;
        send(&mut device, &payload)?;
    }

    // The device checks the signature over the whole image (a few seconds) before it answers
    println!("Checking…");
    device.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut reply = String::new();
    BufReader::new(&device)
        .read_line(&mut reply)
        .context("no answer from the device")?;
    let reply = reply.trim_end();
    if reply != "OK" {
        bail!("the device refused the update: {reply}");
    }

    match firmware.spec.scheme {
        Scheme::EmbassyBoot { .. } => println!(
            "Done. The device restarts, its bootloader swaps the new firmware in (about a minute), \
             and the new firmware confirms itself once it is back on the network; if it does not, \
             the bootloader rolls back. `upkeep log {host}` shows it."
        ),
        Scheme::EspIdf { .. } => println!(
            "Done. The device restarts into the new firmware, in its other OTA slot, which \
             confirms itself once it is back on the network; if it does not, the device goes back \
             to the previous one. `upkeep log {host}` shows it."
        ),
    }
    Ok(())
}

/// The image the device runs, for a delta: from `--base`, else from the store; or why there is
/// none.
fn base_image(
    running: Option<&Running>,
    base: Option<&Path>,
    store: &Store,
    scheme: &Scheme,
) -> Result<std::result::Result<Vec<u8>, String>> {
    let Some(running) = running else {
        return Ok(Err(
            "the device cannot tell what it runs, which a delta starts from".to_owned(),
        ));
    };
    let runs = hex(&running.id[..4]);
    if let Some(path) = base {
        let build = Firmware::read(path)?;
        let image = build.image()?;
        let id = firmware::image_id(scheme, &image)?;
        ensure!(
            id == running.id,
            "{} is not the build the device runs: its image is {}…, and the device runs {runs}…",
            path.display(),
            hex(&id[..4])
        );
        store.save(&id, &image)?;
        return Ok(Ok(image));
    }
    let Some(image) = store.load(&running.id)? else {
        return Ok(Err(format!(
            "the device runs image {runs}…, which is not in {}; for a delta, --base gives \
             the build it runs",
            store.dir.display()
        )));
    };
    // A damaged file makes a delta the device refuses, after sending it
    ensure!(
        image.len() == running.len as usize && firmware::image_id(scheme, &image)? == running.id,
        "{} is damaged: remove it",
        store.path(&running.id).display()
    );
    Ok(Ok(image))
}

/// Send `payload`, saying how far it got.
fn send(device: &mut impl Write, payload: &[u8]) -> Result<()> {
    for (i, chunk) in payload.chunks(4096).enumerate() {
        device.write_all(chunk)?;
        let sent = (i * 4096 + chunk.len()) * 100 / payload.len();
        print!("\rSending: {sent:3} %");
        std::io::stdout().flush()?;
    }
    println!();
    Ok(())
}

fn kib(bytes: usize) -> usize {
    bytes.div_ceil(1024)
}

/// `data`, raw deflate, with the window the device decodes with.
fn deflate(data: &[u8]) -> Vec<u8> {
    let mut compress = Compress::new_with_window_bits(Compression::best(), false, WINDOW_BITS);
    let mut out = Vec::with_capacity(data.len() / 2);
    loop {
        out.reserve(64 * 1024);
        let taken = compress.total_in() as usize;
        let status = compress
            .compress_vec(&data[taken..], &mut out, FlushCompress::Finish)
            .expect("deflate takes any input");
        if status == Status::StreamEnd {
            return out;
        }
    }
}

/// The delta from `base` to `image`: bsdiff, raw deflate.
fn delta(base: &[u8], image: &[u8]) -> Vec<u8> {
    let mut patch = Vec::new();
    bsdiff::diff(base, image, &mut patch).expect("writing to memory does not fail");
    deflate(&patch)
}

/// The images this tool sent, by ID: what the deltas of the next updates start from. In
/// `UPKEEP_IMAGES`, or `upkeep/images` in the user's data directory.
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// The store in `dir`, or where it usually is.
    pub fn new(dir: Option<PathBuf>) -> Result<Self> {
        let dir = match dir {
            Some(dir) => dir,
            None => std::env::var_os("XDG_DATA_HOME")
                .filter(|dir| Path::new(dir).is_absolute())
                .map(PathBuf::from)
                .or_else(|| std::env::home_dir().map(|home| home.join(".local/share")))
                .context("no home directory for the image store: set UPKEEP_IMAGES")?
                .join("upkeep/images"),
        };
        Ok(Self { dir })
    }

    fn path(&self, id: &Id) -> PathBuf {
        self.dir.join(format!("{}.bin", hex(id)))
    }

    /// Keep `image`, of ID `id`.
    pub fn save(&self, id: &Id, image: &[u8]) -> Result<()> {
        let path = self.path(id);
        if path.exists() {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        // Whole, or not at all
        let partial = path.with_extension(format!("{}.part", std::process::id()));
        fs::write(&partial, image)?;
        fs::rename(&partial, &path)?;
        Ok(())
    }

    /// The image of ID `id`, if the store has it.
    pub fn load(&self, id: &Id) -> Result<Option<Vec<u8>>> {
        let path = self.path(id);
        match fs::read(&path) {
            Ok(image) => Ok(Some(image)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use upkeep_wire::update::{Inflater, Patcher, Step};

    use super::*;

    /// What the device makes of a payload, with the decoders of `upkeep-wire`.
    fn decode(payload: &[u8], base: Option<&[u8]>, len: usize) -> Vec<u8> {
        let mut inflater = Box::new(Inflater::new());
        let mut patcher = base.map(|base| Patcher::new(base.len(), len));
        let mut image = Vec::new();
        let mut input = payload;
        loop {
            let before = input.len();
            let mut out = inflater.inflate(&mut input, false).unwrap();
            let progressed = !out.is_empty() || input.len() != before;
            match &mut patcher {
                None => image.extend_from_slice(out),
                Some(patcher) => loop {
                    match patcher.step(&mut out).unwrap() {
                        Step::More => break,
                        Step::Copy(bytes) => image.extend_from_slice(bytes),
                        Step::Mix { base: at, diff } => image.extend(
                            diff.iter()
                                .zip(&base.unwrap()[at..])
                                .map(|(d, b)| d.wrapping_add(*b)),
                        ),
                    }
                },
            }
            if !progressed {
                break;
            }
        }
        assert!(inflater.done());
        if let Some(patcher) = &patcher {
            patcher.finish().unwrap();
        }
        image
    }

    /// Bytes that compress about as code does, and the same with a few changes.
    fn images() -> (Vec<u8>, Vec<u8>) {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let base: Vec<u8> = (0..200_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state % 24) as u8
            })
            .collect();
        let mut image = base.clone();
        image.splice(1000..1000, *b"a new string");
        image[150_000] ^= 0xff;
        (base, image)
    }

    /// The payloads use the window the device decodes with: one that looked further back would
    /// decode wrong.
    #[test]
    fn payloads_decode_on_the_device() {
        let (base, image) = images();
        assert_eq!(decode(&deflate(&image), None, image.len()), image);
        let delta = delta(&base, &image);
        assert!(delta.len() < 1000, "a delta of {} bytes", delta.len());
        assert_eq!(decode(&delta, Some(&base), image.len()), image);
    }

    #[test]
    fn store() {
        let dir = std::env::temp_dir().join(format!("upkeep-store-test-{}", std::process::id()));
        let store = Store::new(Some(dir.clone())).unwrap();
        let id = [0xab; update_wire::ID_LEN];
        assert_eq!(store.load(&id).unwrap(), None);
        store.save(&id, b"image").unwrap();
        // Kept as it was
        store.save(&id, b"other").unwrap();
        assert_eq!(store.load(&id).unwrap().as_deref(), Some(&b"image"[..]));
        fs::remove_dir_all(dir).unwrap();
    }
}
