//! `upkeep`: upkeep of an Embassy + rs-matter device over the network, for firmware built with
//! the `upkeep` crate.
//!
//! - `keygen`: make the key pair that firmware updates are signed with. The firmware builds the
//!   public key in; the private key stays here.
//! - `provision`: give a device its own Matter pairing code, and save its QR code: over a debug
//!   probe with probe-rs for the Pico 2 W, over its USB serial with espflash for the ESP32-C6.
//! - `update`: sign a firmware build, and send it to the device, which swaps it in. For the
//!   ESP32-C6, espflash makes the image.
//! - `log`: stream the log of the device, decoded with the firmware build that runs on it.
//! - `capture`: watch the device's buses.
//!
//! The machine of a firmware build's ELF tells the devices apart: ARM is the Pico 2 W, RISC-V the
//! ESP32-C6. The wire formats are those of the `upkeep` crate.

mod pairing;
mod provision;

use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use defmt_decoder::{DecodeError, Locations, Table};
use ed25519_dalek::{Signer, SigningKey};
use object::read::elf::{ElfFile32, FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSymbol, elf};
use sha2::{Digest, Sha512};
use socket2::{SockRef, TcpKeepalive};

const LOG_PORT: u16 = 19021;
const UPDATE_PORT: u16 = 19022;
const CAPTURE_PORT: u16 = 19023;
/// Bytes of a capture record: time (µs, u64), channel (u8), kind (u8), data (u16).
const CAPTURE_RECORD: usize = 12;
const UPDATE_MAGIC: &[u8; 4] = b"FJU1";

/// Where the flash is mapped: the linker symbols of the partitions are offsets from here.
const FLASH_BASE: u64 = 0x1000_0000;

/// The ELF of the firmware: `--elf`, or this variable.
const ELF_ENV: &str = "UPKEEP_ELF";

/// The device a firmware build is for.
#[derive(Clone, Copy)]
enum Device {
    /// The Raspberry Pi Pico 2 W (ARM).
    Pico,
    /// The ESP32-C6 (RISC-V).
    Esp32c6,
}

#[derive(Parser)]
#[command(name = "upkeep", about, version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make the key pair that firmware updates are signed with
    Keygen {
        /// Where to put `update.key` (private) and `update.pub` (built into the firmware)
        #[arg(long, env = "UPKEEP_KEYS", default_value = "keys")]
        keys: PathBuf,
    },
    /// Give the device its own Matter pairing code: a random passcode and discriminator; the
    /// device gets the passcode's verifier (in its FACTORY partition), and the QR code is saved
    /// here. Once per device, after the first install, with the firmware running.
    ///
    /// The Pico 2 W is reached through a debug probe, with probe-rs; the ESP32-C6 over its USB
    /// serial, with espflash (`ESPFLASH_PORT` chooses the port). Either restarts afterwards.
    Provision {
        /// The firmware build (ELF): which device it is, and for the Pico 2 W, where its FACTORY
        /// partition is (the ESP32-C6's partition table says)
        #[arg(long, env = ELF_ENV)]
        elf: PathBuf,
        /// Where to save the QR code (SVG) [default: pairing-<manual pairing code>.svg]
        #[arg(long)]
        qr: Option<PathBuf>,
        /// The vendor ID the firmware introduces itself with
        #[arg(long, default_value = "0xFFF1", value_parser = parse_u16)]
        vid: u16,
        /// The product ID the firmware introduces itself with
        #[arg(long, default_value = "0x8001", value_parser = parse_u16)]
        pid: u16,
        /// The chip, as probe-rs names it (the Pico 2 W only)
        #[arg(long, default_value = "RP235x")]
        chip: String,
        /// Give a device that has its pairing code a new one (the old QR code stops working)
        #[arg(long)]
        force: bool,
    },
    /// Sign a firmware build and send it to the device (for the ESP32-C6, espflash makes the
    /// image)
    Update {
        /// The device: IP address, or host name (`<MAC>.local`, from its log)
        host: String,
        /// The firmware build (ELF)
        #[arg(long, env = ELF_ENV)]
        elf: PathBuf,
        /// Where `update.key` is
        #[arg(long, env = "UPKEEP_KEYS", default_value = "keys")]
        keys: PathBuf,
    },
    /// Stream the log of the device; reconnects across restarts (Ctrl-C to stop)
    Log {
        /// The device: IP address, or host name (`<MAC>.local`, from its log)
        host: String,
        /// The firmware build (ELF) that runs on the device
        #[arg(long, env = ELF_ENV)]
        elf: PathBuf,
    },
    /// Watch the traffic of the device's buses, live: one line per character, idle gap, or error,
    /// below any framing; reconnects across restarts (Ctrl-C to stop)
    ///
    /// Lines: the time (s since boot), the channel, and the event: `gap`, `rx XX`, `tx XX`
    /// (queued for sending), `framing XXX` and `parity XXX` (the raw bits of a bad character),
    /// `lost N` (records the device dropped). Save them for offline analysis by redirecting.
    Capture {
        /// The device: IP address, or host name (`<MAC>.local`, from its log)
        host: String,
        /// The channels to watch (1 to 32: the firmware's buses), comma separated
        #[arg(long, value_delimiter = ',', default_value = "1")]
        channels: Vec<u8>,
        /// Ask the firmware not to transmit on these channels while watching, to see the other
        /// devices alone
        #[arg(long)]
        passive: bool,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen { keys } => keygen(&keys),
        Command::Provision {
            elf,
            qr,
            vid,
            pid,
            chip,
            force,
        } => {
            let elf = fs::read(&elf).with_context(|| format!("reading {}", elf.display()))?;
            provision::provision(provision::Options {
                access: match device(&elf)? {
                    Device::Pico => provision::Access::Probe {
                        address: symbol(&elf, "__factory_start")?,
                        chip,
                    },
                    Device::Esp32c6 => provision::Access::Serial,
                },
                vid,
                pid,
                qr,
                force,
            })
        }
        Command::Update { host, elf, keys } => update(&host, &elf, &keys),
        Command::Log { host, elf } => log(&host, &elf),
        Command::Capture {
            host,
            channels,
            passive,
        } => capture(&host, &channels, passive),
    }
}

fn parse_u16(text: &str) -> Result<u16> {
    Ok(match text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        Some(hex) => u16::from_str_radix(hex, 16)?,
        None => text.parse()?,
    })
}

/// The device that `elf` is a build for, by its machine.
fn device(elf: &[u8]) -> Result<Device> {
    let file = ElfFile32::<Endianness>::parse(elf).context("not an ELF file")?;
    match file.elf_header().e_machine(file.endian()) {
        elf::EM_ARM => Ok(Device::Pico),
        elf::EM_RISCV => Ok(Device::Esp32c6),
        machine => bail!(
            "an ELF for machine {machine}: neither the Pico 2 W (ARM) nor the ESP32-C6 (RISC-V)"
        ),
    }
}

/// The address of `name`, a partition symbol of `layout.x` (an offset in flash) in `elf`.
fn symbol(elf: &[u8], name: &str) -> Result<u64> {
    let file = ElfFile32::<Endianness>::parse(elf).context("not an ELF file")?;
    file.symbols()
        .find(|symbol| symbol.name() == Ok(name))
        .map(|symbol| FLASH_BASE + symbol.address())
        .with_context(|| format!("no {name} in the ELF: not a build of a firmware using upkeep"))
}

fn keygen(keys: &Path) -> Result<()> {
    let private = keys.join("update.key");
    let public = keys.join("update.pub");
    ensure!(
        !private.exists() && !public.exists(),
        "{} already has a key pair; devices only take updates signed with the key they were \
         built with, so it is not replaced",
        keys.display()
    );

    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let key = SigningKey::from_bytes(&seed);

    fs::create_dir_all(keys)?;
    write_private(&private, &seed)?;
    fs::write(&public, key.verifying_key().as_bytes())?;
    println!(
        "Private key: {} (keep it; never commit it)",
        private.display()
    );
    println!(
        "Public key:  {} (built into the firmware)",
        public.display()
    );

    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, seed: &[u8; 32]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(seed)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, seed: &[u8; 32]) -> Result<()> {
    Ok(fs::write(path, seed)?)
}

fn update(host: &str, elf_path: &Path, keys: &Path) -> Result<()> {
    let elf = fs::read(elf_path).with_context(|| format!("reading {}", elf_path.display()))?;
    let target = device(&elf)?;
    let image = match target {
        Device::Pico => image(&elf)?,
        Device::Esp32c6 => esp_image(elf_path)?,
    };

    let key_path = keys.join("update.key");
    let seed: [u8; 32] = fs::read(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} is not a key", key_path.display()))?;
    let key = SigningKey::from_bytes(&seed);
    let digest = Sha512::digest(&image);
    let signature = key.sign(&digest);
    println!(
        "Image: {} KiB, SHA-512 {}…",
        image.len().div_ceil(1024),
        hex(&digest[..8])
    );

    let mut device = connect(host, UPDATE_PORT)?;
    device.write_all(UPDATE_MAGIC)?;
    device.write_all(&(image.len() as u32).to_le_bytes())?;
    device.write_all(&signature.to_bytes())?;
    for (i, chunk) in image.chunks(4096).enumerate() {
        device.write_all(chunk)?;
        let sent = (i * 4096 + chunk.len()) * 100 / image.len();
        print!("\rSending: {sent:3} %");
        std::io::stdout().flush()?;
    }
    println!();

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

    match target {
        Device::Pico => println!(
            "Done. The device restarts, its bootloader swaps the new firmware in (about a minute), \
             and the new firmware confirms itself once it is back on the network; if it does not, \
             the bootloader rolls back. `upkeep log {host}` shows it."
        ),
        Device::Esp32c6 => println!(
            "Done. The device restarts into the new firmware, in its other OTA slot, which \
             confirms itself once it is back on the network; if it does not, the device goes back \
             to the previous one. `upkeep log {host}` shows it."
        ),
    }
    Ok(())
}

/// The ESP-IDF app image of `elf`, an ESP32-C6 build, as `espflash save-image` makes it: what an
/// OTA slot holds.
fn esp_image(elf: &Path) -> Result<Vec<u8>> {
    let path = temp_path("image");
    let result = espflash(&[
        OsStr::new("save-image"),
        OsStr::new("--chip"),
        OsStr::new("esp32c6"),
        elf.as_os_str(),
        path.as_os_str(),
    ])
    .and_then(|()| fs::read(&path).context("espflash made no image"));
    fs::remove_file(&path).ok();
    result
}

/// Run espflash, the tool for the ESP32-C6, with `args`.
fn espflash(args: &[&OsStr]) -> Result<()> {
    let status = std::process::Command::new("espflash")
        .args(args)
        .status()
        .context("cannot run espflash (`cargo install espflash --locked` installs it)")?;
    ensure!(
        status.success(),
        "espflash {} failed",
        args[0].to_string_lossy()
    );
    Ok(())
}

/// A file of this run in the temporary directory, for the tools that take files.
fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("upkeep-{name}-{}.bin", std::process::id()))
}

/// The image of the ACTIVE partition that `elf` loads: its loadable segments, at their load
/// addresses, from the start of the partition.
fn image(elf: &[u8]) -> Result<Vec<u8>> {
    let file = ElfFile32::<Endianness>::parse(elf).context("not an ELF file")?;
    let start = symbol(elf, "__bootloader_active_start")?;
    let end = symbol(elf, "__bootloader_active_end")?;

    let endian = file.endian();
    let mut image = Vec::new();
    for segment in file.elf_header().program_headers(endian, elf)? {
        if segment.p_type(endian) != elf::PT_LOAD || segment.p_filesz(endian) == 0 {
            continue;
        }
        let address = u64::from(segment.p_paddr(endian));
        let data = segment
            .data(endian, elf)
            .map_err(|()| anyhow::anyhow!("bad segment"))?;
        ensure!(
            address >= start && address + data.len() as u64 <= end,
            "a segment at {address:#x} is outside the ACTIVE partition ({start:#x}..{end:#x})"
        );

        let offset = (address - start) as usize;
        if image.len() < offset + data.len() {
            // Gaps read as erased flash
            image.resize(offset + data.len(), 0xff);
        }
        image[offset..offset + data.len()].copy_from_slice(data);
    }
    ensure!(!image.is_empty(), "nothing to load in the ELF");

    Ok(image)
}

fn log(host: &str, elf: &Path) -> Result<()> {
    let elf = fs::read(elf).with_context(|| format!("reading {}", elf.display()))?;
    let table = Table::parse(&elf)?.context("no defmt data in the ELF")?;
    let locations = table.get_locations(&elf)?;

    let mut waiting = false;
    loop {
        let mut device = match connect(host, LOG_PORT) {
            Ok(device) => device,
            Err(e) => {
                if !waiting {
                    eprintln!("({e:#}; retrying)");
                    waiting = true;
                }
                sleep(Duration::from_secs(2));
                continue;
            }
        };
        waiting = false;
        eprintln!("(connected to {host})");

        let mut decoder = table.new_stream_decoder();
        let mut buf = [0; 1024];
        loop {
            let n = match device.read(&mut buf) {
                // The device closes the log cleanly only when another client takes it over
                Ok(0) => {
                    eprintln!("(another client took the log over)");
                    return Ok(());
                }
                Err(_) => break,
                Ok(n) => n,
            };
            decoder.received(&buf[..n]);
            loop {
                match decoder.decode() {
                    Ok(frame) => print_frame(&frame, &locations),
                    Err(DecodeError::UnexpectedEof) => break,
                    Err(DecodeError::Malformed) => eprintln!("(malformed frame skipped)"),
                }
            }
        }
        eprintln!("(disconnected: the device may be restarting)");
    }
}

fn capture(host: &str, channels: &[u8], passive: bool) -> Result<()> {
    let mut mask = 0u32;
    for &channel in channels {
        ensure!(
            (1..=32).contains(&channel),
            "channel {channel} is not 1 to 32"
        );
        mask |= 1 << (channel - 1);
    }
    let mut subscription = mask.to_le_bytes().to_vec();
    subscription.extend_from_slice(&if passive { mask } else { 0 }.to_le_bytes());

    let mut out = std::io::stdout().lock();
    let mut waiting = false;
    loop {
        let mut device = match connect(host, CAPTURE_PORT) {
            Ok(device) => device,
            Err(e) => {
                if !waiting {
                    eprintln!("({e:#}; retrying)");
                    waiting = true;
                }
                sleep(Duration::from_secs(2));
                continue;
            }
        };
        waiting = false;
        device.write_all(&subscription)?;
        eprintln!(
            "(watching channels {channels:?} of {host}{})",
            if passive { ", passive" } else { "" }
        );

        let mut device = BufReader::new(device);
        let mut record = [0; CAPTURE_RECORD];
        loop {
            match device.read_exact(&mut record) {
                Ok(()) => {}
                // The device closes the capture cleanly only when another client takes it over
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    eprintln!("(another client took the capture over)");
                    return Ok(());
                }
                Err(_) => break,
            }

            let micros = u64::from_le_bytes(record[..8].try_into().unwrap());
            let channel = record[8];
            let data = u16::from_le_bytes([record[10], record[11]]);
            let time = format!("{:>5}.{:06}", micros / 1_000_000, micros % 1_000_000);
            let line = match record[9] {
                0 => format!("{time} {channel:>2} gap"),
                1 => format!("{time} {channel:>2} rx {data:02x}"),
                2 => format!("{time} {channel:>2} framing {data:03x}"),
                3 => format!("{time} {channel:>2} parity {data:03x}"),
                4 => format!("{time} {channel:>2} tx {data:02x}"),
                5 => format!("{time}  - lost {data}"),
                kind => format!("{time} {channel:>2} unknown-{kind} {data:04x}"),
            };
            // Stop when the output goes away (`| head`)
            if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
                return Ok(());
            }
        }
        eprintln!("(disconnected: the device may be restarting)");
    }
}

fn print_frame(frame: &defmt_decoder::Frame, locations: &Locations) {
    let timestamp = frame
        .display_timestamp()
        .map(|t| t.to_string())
        .unwrap_or_default();
    let level = frame
        .level()
        .map(|level| format!("{level:?}").to_uppercase())
        .unwrap_or_default();
    // As probe-rs shows them: the crate, and the file and line
    let location = locations
        .get(&frame.index())
        .map(|l| {
            let krate = l.module.split("::").next().unwrap_or_default();
            let file = l.file.file_name().unwrap_or_default().to_string_lossy();
            format!("  ({krate} {file}:{})", l.line)
        })
        .unwrap_or_default();
    println!(
        "{timestamp:>10} {level:<5} {}{location}",
        frame.display_message()
    );
}

fn connect(host: &str, port: u16) -> Result<TcpStream> {
    let address = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve {host}"))?
        .next()
        .with_context(|| format!("no address for {host}"))?;
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))
        .with_context(|| format!("cannot connect to {address}"))?;

    // A device that restarts vanishes without closing the connection: probe it, so that a
    // quiet connection to it fails within half a minute
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    SockRef::from(&stream).set_tcp_keepalive(&keepalive)?;

    Ok(stream)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
