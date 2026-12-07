//! `upkeep provision`: give a device its own pairing code. The passcode and the discriminator are
//! random; the device gets the SPAKE2+ verifier of the passcode, written to its FACTORY
//! partition; the passcode goes into the QR code and the manual pairing code, which are saved
//! here (and shown). The record is the one `upkeep::commissioning` reads.
//!
//! The Pico 2 W is reached through a debug probe, with probe-rs; the ESP32-C6 over its USB
//! serial, with espflash (probe-rs cannot read its flash), and its partition table says where
//! the FACTORY partition is.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use qrcode::render::unicode::Dense1x2;
use qrcode::{Color, EcLevel, QrCode};

use crate::pairing::{self, VERIFIER_LEN};

/// The first and last bytes of a record.
const MAGIC: &[u8; 8] = b"UPKCOMM1";
/// Bytes of a record: see `upkeep::commissioning`.
const RECORD_LEN: usize = 156;
const SALT: usize = 16;
const SALT_LEN: usize = 32;
const VERIFIER: usize = 48;
const END: usize = 148;

/// The PBKDF2 iteration count of the verifier: what a commissioner spends on the passcode, and
/// someone who got hold of the verifier on each guess.
const ITERATIONS: u32 = 10_000;

/// Where the ESP32-C6's partition table is in flash, and its size (those of ESP-IDF).
const PARTITION_TABLE: u64 = 0x8000;
const PARTITION_TABLE_LEN: usize = 0xc00;
/// Bytes of an entry of the partition table.
const PARTITION_ENTRY_LEN: usize = 32;
/// The first bytes of an entry of the partition table.
const PARTITION_MAGIC: [u8; 2] = [0xaa, 0x50];
/// The type and subtype of the FACTORY partition (custom ones, in the firmware's partitions.csv).
const FACTORY_PARTITION: [u8; 2] = [0x40, 0x00];

/// How the device is reached.
pub enum Access {
    /// Through a debug probe, with probe-rs (the Pico 2 W): `chip` as probe-rs names it, and the
    /// `address` of the FACTORY partition.
    Probe { chip: String, address: u64 },
    /// Over its USB serial, with espflash (the ESP32-C6).
    Serial,
}

impl Access {
    /// The address of the FACTORY partition, and the record there (or whatever is in its place).
    fn read(&self) -> Result<(u64, Vec<u8>)> {
        match self {
            Self::Probe { chip, address } => {
                Ok((*address, probe_read(chip, *address, RECORD_LEN)?))
            }
            Self::Serial => {
                let table = espflash_read(PARTITION_TABLE, PARTITION_TABLE_LEN)?;
                let (offset, size) = factory_partition(&table)?;
                ensure!(
                    size as usize >= RECORD_LEN,
                    "the FACTORY partition ({size} bytes) is too small for the record"
                );
                let offset = u64::from(offset);
                Ok((offset, espflash_read(offset, RECORD_LEN)?))
            }
        }
    }

    /// Write `record` at `address`, and restart the device.
    fn write(&self, address: u64, record: &[u8]) -> Result<()> {
        match self {
            Self::Probe { chip, .. } => probe_write(chip, address, record),
            Self::Serial => espflash_write(address, record),
        }
    }
}

pub struct Options {
    pub access: Access,
    pub vid: u16,
    pub pid: u16,
    /// Where to save the QR code; by default `pairing-<manual code>.svg`.
    pub qr: Option<PathBuf>,
    /// Replace the record of a device that already has one.
    pub force: bool,
}

pub fn provision(options: Options) -> Result<()> {
    let Options {
        access,
        vid,
        pid,
        qr,
        force,
    } = options;

    let (address, current) = access.read()?;
    if current.len() == RECORD_LEN && &current[..8] == MAGIC && &current[END..] == MAGIC {
        ensure!(
            force,
            "the device already has its pairing code (its QR code is wherever it was saved \
             then). --force gives it a new one, and the old QR code stops working; the \
             controllers it is commissioned into keep it."
        );
    }

    let passcode = loop {
        let passcode = u32::from_le_bytes(random()) % 100_000_000;
        if pairing::valid_passcode(passcode) {
            break passcode;
        }
    };
    let discriminator = u16::from_le_bytes(random()) & 0xfff;
    let salt: [u8; SALT_LEN] = random();
    let record = record(
        discriminator,
        &salt,
        &pairing::verifier(passcode, &salt, ITERATIONS),
    );

    let payload = pairing::qr_payload(vid, pid, discriminator, passcode);
    let manual = pairing::manual_code(discriminator, passcode);
    let code = QrCode::with_error_correction_level(&payload, EcLevel::M)?;

    // The QR code first: a device given a code that nobody kept would need provisioning again
    let qr = qr.unwrap_or_else(|| PathBuf::from(format!("pairing-{manual}.svg")));
    fs::write(&qr, svg(&code, &payload, &manual))
        .with_context(|| format!("cannot write {}", qr.display()))?;

    if let Err(err) = access.write(address, &record) {
        fs::remove_file(&qr).ok();
        return Err(err);
    }

    let picture = code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build();
    println!("{picture}");
    println!("Manual pairing code: {manual}");
    println!("QR code payload:     {payload}");
    println!("Discriminator:       {discriminator}");
    println!(
        "Saved to {}; the device has restarted with it.",
        qr.display()
    );

    Ok(())
}

/// The record of `upkeep::commissioning`.
fn record(discriminator: u16, salt: &[u8; SALT_LEN], verifier: &[u8; VERIFIER_LEN]) -> Vec<u8> {
    let mut record = vec![0; RECORD_LEN];
    record[..8].copy_from_slice(MAGIC);
    record[8..10].copy_from_slice(&discriminator.to_le_bytes());
    record[10] = SALT_LEN as u8;
    record[12..16].copy_from_slice(&ITERATIONS.to_le_bytes());
    record[SALT..SALT + SALT_LEN].copy_from_slice(salt);
    record[VERIFIER..VERIFIER + VERIFIER_LEN].copy_from_slice(verifier);
    record[END..].copy_from_slice(MAGIC);
    record
}

/// The QR code, with the manual pairing code and the payload under it.
fn svg(code: &QrCode, payload: &str, manual: &str) -> String {
    const BORDER: usize = 4;

    let width = code.width();
    let size = width + 2 * BORDER;
    let height = size + 7;
    let middle = size as f32 / 2.0;

    let mut modules = String::new();
    for (i, color) in code.to_colors().into_iter().enumerate() {
        if color == Color::Dark {
            let (x, y) = (BORDER + i % width, BORDER + i / width);
            write!(modules, "M{x} {y}h1v1h-1z").unwrap();
        }
    }

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {height}" width="{w}mm" height="{h}mm">
<rect width="{size}" height="{height}" fill="#fff"/>
<path d="{modules}" fill="#000" shape-rendering="crispEdges"/>
<text x="{middle}" y="{y1}" font-family="monospace" font-size="2.8" text-anchor="middle">{manual}</text>
<text x="{middle}" y="{y2}" font-family="monospace" font-size="1.4" text-anchor="middle">{payload}</text>
</svg>
"##,
        w = size * 3 / 2,
        h = height * 3 / 2,
        y1 = size + 1,
        y2 = size + 4,
    )
}

/// Read `len` bytes of the device's memory at `address`, through probe-rs.
fn probe_read(chip: &str, address: u64, len: usize) -> Result<Vec<u8>> {
    let output = Command::new("probe-rs")
        .args([
            "read",
            "--chip",
            chip,
            "b8",
            &format!("{address:#x}"),
            &len.to_string(),
        ])
        .output()
        .context("cannot run probe-rs")?;
    if !output.status.success() {
        bail!(
            "probe-rs could not read the device: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).context("unexpected probe-rs output"))
        .collect()
}

/// Write `record` at `address`, through probe-rs, and restart the device.
fn probe_write(chip: &str, address: u64, record: &[u8]) -> Result<()> {
    let path = crate::temp_path("factory");
    fs::write(&path, record)?;
    let result = probe_rs(&[
        "download",
        "--chip",
        chip,
        "--binary-format",
        "bin",
        "--base-address",
        &format!("{address:#x}"),
        "--verify",
        path_str(&path)?,
    ]);
    fs::remove_file(&path).ok();
    result?;

    probe_rs(&["reset", "--chip", chip])
}

fn probe_rs(args: &[&str]) -> Result<()> {
    let status = Command::new("probe-rs")
        .args(args)
        .status()
        .context("cannot run probe-rs")?;
    ensure!(status.success(), "probe-rs {} failed", args[0]);
    Ok(())
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .context("the temporary directory is not UTF-8")
}

/// The offset and the size of the FACTORY partition in `table`, an ESP-IDF partition table:
/// entries of 32 bytes (the magic, the type and the subtype, the offset and the size (u32 LE),
/// the label and the flags), up to the first that is not one (the MD5 entry, or erased flash).
fn factory_partition(table: &[u8]) -> Result<(u32, u32)> {
    let (entries, _) = table.as_chunks::<PARTITION_ENTRY_LEN>();
    entries
        .iter()
        .take_while(|entry| entry[..2] == PARTITION_MAGIC)
        .find(|entry| entry[2..4] == FACTORY_PARTITION)
        .map(|entry| {
            (
                u32::from_le_bytes(entry[4..8].try_into().unwrap()),
                u32::from_le_bytes(entry[8..12].try_into().unwrap()),
            )
        })
        .context(
            "no FACTORY partition (type 0x40, subtype 0x00) in the device's partition table: \
             not a firmware using upkeep",
        )
}

/// Read `len` bytes of the ESP32-C6's flash at `offset`, with espflash (which restarts it after).
fn espflash_read(offset: u64, len: usize) -> Result<Vec<u8>> {
    let path = crate::temp_path("read");
    let result = crate::espflash(&[
        OsStr::new("read-flash"),
        OsStr::new("--chip"),
        OsStr::new("esp32c6"),
        OsStr::new(&format!("{offset:#x}")),
        OsStr::new(&format!("{len:#x}")),
        path.as_os_str(),
    ])
    .and_then(|()| fs::read(&path).context("espflash read nothing"));
    fs::remove_file(&path).ok();
    result
}

/// Write `record` at `offset` of the ESP32-C6's flash, with espflash, and restart the device.
fn espflash_write(offset: u64, record: &[u8]) -> Result<()> {
    let path = crate::temp_path("factory");
    fs::write(&path, record)?;
    let result = crate::espflash(&[
        OsStr::new("write-bin"),
        OsStr::new("--chip"),
        OsStr::new("esp32c6"),
        OsStr::new("--after"),
        OsStr::new("hard-reset"),
        OsStr::new(&format!("{offset:#x}")),
        path.as_os_str(),
    ]);
    fs::remove_file(&path).ok();
    result
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("no randomness from the OS");
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_matches_upkeep_commissioning() {
        let record = record(0xabc, &[7; SALT_LEN], &[9; VERIFIER_LEN]);

        assert_eq!(record.len() % 4, 0);
        assert_eq!(&record[..8], MAGIC);
        assert_eq!(&record[8..12], &[0xbc, 0x0a, 32, 0]);
        assert_eq!(&record[12..16], &10_000u32.to_le_bytes());
        assert_eq!(&record[16..48], &[7; 32]);
        assert_eq!(&record[48..145], &[9; 97]);
        assert_eq!(&record[145..148], &[0; 3]);
        assert_eq!(&record[148..], MAGIC);
    }

    /// An entry of an ESP-IDF partition table.
    fn entry(kind: u8, subtype: u8, offset: u32, size: u32, label: &str) -> Vec<u8> {
        let mut entry = vec![0xaa, 0x50, kind, subtype];
        entry.extend_from_slice(&offset.to_le_bytes());
        entry.extend_from_slice(&size.to_le_bytes());
        let mut name = [0; 16];
        name[..label.len()].copy_from_slice(label.as_bytes());
        entry.extend_from_slice(&name);
        entry.extend_from_slice(&0u32.to_le_bytes());
        entry
    }

    /// The partition table of the ESP32-C6 firmware, with or without its FACTORY partition, as
    /// read from the device: the MD5 entry ends it, erased flash follows.
    fn table(factory: bool) -> Vec<u8> {
        let mut table = entry(0x01, 0x00, 0x9000, 0x2000, "otadata");
        if factory {
            table.extend(entry(0x40, 0x00, 0xb000, 0x1000, "factory"));
        }
        table.extend(entry(0x00, 0x10, 0x10000, 0x1e0000, "ota_0"));
        table.extend(entry(0x00, 0x11, 0x1f0000, 0x1e0000, "ota_1"));
        table.extend(entry(0x40, 0x01, 0x3d0000, 0x30000, "matter"));
        table.extend([0xeb, 0xeb]);
        table.extend([0xff; 14]);
        table.extend([0x5a; 16]);
        table.resize(PARTITION_TABLE_LEN, 0xff);
        table
    }

    #[test]
    fn finds_the_factory_partition() {
        assert_eq!(factory_partition(&table(true)).unwrap(), (0xb000, 0x1000));
    }

    #[test]
    fn no_factory_partition() {
        assert!(factory_partition(&table(false)).is_err());
    }

    #[test]
    fn factory_partition_ends_at_the_md5_entry() {
        let mut table = table(false);
        table[6 * PARTITION_ENTRY_LEN..7 * PARTITION_ENTRY_LEN]
            .copy_from_slice(&entry(0x40, 0x00, 0xb000, 0x1000, "factory"));
        assert!(factory_partition(&table).is_err());
    }
}
