//! `upkeep provision`: give a device its own pairing code, over the debug probe. The passcode and
//! the discriminator are random; the device gets the SPAKE2+ verifier of the passcode, written to
//! its FACTORY partition; the passcode goes into the QR code and the manual pairing code, which
//! are saved here (and shown). The record is the one `upkeep::commissioning` reads.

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

pub struct Options {
    /// The address of the FACTORY partition.
    pub address: u64,
    /// The probe-rs name of the chip.
    pub chip: String,
    pub vid: u16,
    pub pid: u16,
    /// Where to save the QR code; by default `pairing-<manual code>.svg`.
    pub qr: Option<PathBuf>,
    /// Replace the record of a device that already has one.
    pub force: bool,
}

pub fn provision(options: Options) -> Result<()> {
    let Options {
        address,
        chip,
        vid,
        pid,
        qr,
        force,
    } = options;

    let current = probe_read(&chip, address, RECORD_LEN)?;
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

    if let Err(err) = write_record(&chip, address, &record) {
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
fn write_record(chip: &str, address: u64, record: &[u8]) -> Result<()> {
    let path = std::env::temp_dir().join(format!("upkeep-factory-{}.bin", std::process::id()));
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
}
