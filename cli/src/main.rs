//! `upkeep`: upkeep of an Embassy + rs-matter device over the network, for firmware built with
//! the `upkeep` crate.
//!
//! - `keygen`: make the key pair that firmware updates are signed with. The firmware builds the
//!   public key in; the private key stays here.
//! - `provision`: give a device its own Matter pairing code, and save its QR code: over a debug
//!   probe with probe-rs, or over the USB serial with espflash, as its board wants.
//! - `update`: sign a firmware build, and send it to the device, which swaps it in.
//! - `log`: stream the log of the device, decoded with the firmware build that runs on it.
//! - `capture`: watch the device's buses.
//! - `pins`: give a firmware's workspace the dependency revisions and patches of upkeep.
//!
//! A firmware build says what it is (its board, its product, its Matter IDs) with its
//! descriptor, which the tool reads from the ELF; the device sends it too when a client
//! connects, with the version of its protocols. The wire formats are those of `upkeep-wire`;
//! the boards, `boards`.

mod boards;
mod firmware;
mod pairing;
mod pins;
mod provision;

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use defmt_decoder::{DecodeError, Locations, Table};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha512};
use socket2::{SockRef, TcpKeepalive};
use upkeep_wire::capture::{self, CanEvent, CanId, Event, SerialEvent, Subscription};
use upkeep_wire::device::{self, Descriptor};
use upkeep_wire::{log as log_wire, update as update_wire};

use crate::boards::Scheme;
use crate::firmware::Firmware;

/// The ELF of the firmware: `--elf`, or this variable.
const ELF_ENV: &str = "UPKEEP_ELF";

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
    /// The device is reached as its board wants: through a debug probe with probe-rs (RP2350), or
    /// over its USB serial with espflash (ESP32 chips; `ESPFLASH_PORT` chooses the port). It
    /// restarts afterwards. The QR code has the vendor and product IDs of the firmware.
    Provision {
        /// The firmware build (ELF): which board it is, where its FACTORY partition is, and its
        /// vendor and product IDs
        #[arg(long, env = ELF_ENV)]
        elf: PathBuf,
        /// Where to save the QR code (SVG) [default: pairing-<manual pairing code>.svg]
        #[arg(long)]
        qr: Option<PathBuf>,
        /// Give a device that has its pairing code a new one (the old QR code stops working)
        #[arg(long)]
        force: bool,
    },
    /// Sign a firmware build and send it to the device. It must be a build of the same product
    /// (its product key), for the same board, as the firmware the device runs, and fit the
    /// device's update slot.
    Update {
        /// The device: IP address, or host name (`<MAC>.local`, from its log)
        host: String,
        /// The firmware build (ELF)
        #[arg(long, env = ELF_ENV)]
        elf: PathBuf,
        /// Where `update.key` is
        #[arg(long, env = "UPKEEP_KEYS", default_value = "keys")]
        keys: PathBuf,
        /// Send a build of another product than the device runs: when the product changes its
        /// key
        #[arg(long)]
        force: bool,
    },
    /// Stream the log of the device; reconnects across restarts (Ctrl-C to stop)
    Log {
        /// The device: IP address, or host name (`<MAC>.local`, from its log)
        host: String,
        /// The firmware build (ELF) that runs on the device
        #[arg(long, env = ELF_ENV)]
        elf: PathBuf,
    },
    /// Watch the traffic of the device's buses, live, one line per event, below any framing;
    /// reconnects across restarts (Ctrl-C to stop)
    ///
    /// Lines: the time (s since boot), the channel, and the event. Serial buses: `gap`, `break`,
    /// `rx XX`, `tx XX` (queued for sending), `framing XXX` and `parity XXX` (the raw bits of a
    /// bad character; 0 where the receiver does not tell them). CAN buses: `can-rx ID [N] XX …`
    /// and `can-tx …` (ID in hex: 3 digits standard, 8 extended; `remote` for a remote frame),
    /// `can-error NAME` (`bus-off`, `no-ack`, `invalid-frame`, `overrun`, `bit`, `stuff`, `crc`,
    /// `form`, `error-passive`, `tx-timeout`, `other`; a board's own codes in hex). Also `lost N`
    /// (records the device dropped). Save them for offline analysis by redirecting.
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
    /// Give a firmware's workspace upkeep's dependency pins: the revisions of the git
    /// dependencies (Embassy, rs-matter, esp-hal, OpenThread) and the `[patch.crates-io]` that
    /// upkeep is written for, from the `pins.toml` of the upkeep the workspace builds.
    ///
    /// Cargo only applies the patches of the workspace it builds, so the firmware's workspace
    /// carries them; this writes them into its `Cargo.toml`, leaving the rest as it is: the
    /// revisions of the git dependencies it declares, and the patches of the crates its
    /// `Cargo.lock` has.
    Pins {
        /// The workspace: its directory
        #[arg(default_value = ".")]
        workspace: PathBuf,
        /// Only check: fail if the workspace's pins are not upkeep's
        #[arg(long)]
        check: bool,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen { keys } => keygen(&keys),
        Command::Provision { elf, qr, force } => provision::provision(provision::Options {
            firmware: Firmware::read(&elf)?,
            qr,
            force,
        }),
        Command::Update {
            host,
            elf,
            keys,
            force,
        } => update(&host, &Firmware::read(&elf)?, &keys, force),
        Command::Log { host, elf } => log(&host, &elf),
        Command::Capture {
            host,
            channels,
            passive,
        } => capture(&host, &channels, passive),
        Command::Pins { workspace, check } => pins::pins(&workspace, check),
    }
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

/// From what share of the device's update slot (%) an update says the slot is nearly full.
const NEARLY_FULL: usize = 90;

fn update(host: &str, firmware: &Firmware, keys: &Path, force: bool) -> Result<()> {
    let key_path = keys.join("update.key");
    let seed: [u8; 32] = fs::read(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} is not a key", key_path.display()))?;

    let (mut device, running) =
        connect_service(host, update_wire::PORT).map_err(Unreachable::into_error)?;
    ensure!(
        running.board == firmware.descriptor.board,
        "{host} is a {}, and {} a build for the {}",
        firmware::board(&running)?.name,
        firmware.path.display(),
        firmware.spec.name
    );
    check_product(host, &running, firmware, force)?;
    // How large an image the device takes (it says from version 2 on)
    let capacity = if running.version >= 2 {
        let mut bytes = [0; update_wire::CAPACITY_LEN];
        device.set_read_timeout(Some(Duration::from_secs(10)))?;
        device
            .read_exact(&mut bytes)
            .context("the device did not say how large its update slot is")?;
        Some(u32::from_le_bytes(bytes) as usize)
    } else {
        None
    };

    let image = firmware.image()?;
    let digest = Sha512::digest(&image);
    let signature = SigningKey::from_bytes(&seed).sign(&digest);
    let kib = |bytes: usize| bytes.div_ceil(1024);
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

    let header = update_wire::Header {
        len: image.len().try_into().context("the image is too large")?,
        signature: signature.to_bytes(),
    };
    device.write_all(&header.encode())?;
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

fn log(host: &str, elf: &Path) -> Result<()> {
    let elf = fs::read(elf).with_context(|| format!("reading {}", elf.display()))?;
    let table = Table::parse(&elf)?.context("no defmt data in the ELF")?;
    let locations = table.get_locations(&elf)?;

    let mut waiting = false;
    loop {
        let mut device = match connect(host, log_wire::PORT) {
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
        mask |= Subscription::bit(channel);
    }
    let subscription = Subscription {
        channels: mask,
        passive: if passive { mask } else { 0 },
    }
    .encode();

    let mut out = std::io::stdout().lock();
    let mut waiting = false;
    loop {
        let mut device = match connect_service(host, capture::PORT) {
            Ok((device, _)) => device,
            Err(Unreachable::Refused(e)) => return Err(e),
            Err(Unreachable::Away(e)) => {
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
        let mut header = [0; capture::HEADER_LEN];
        let mut payload = vec![0; usize::from(u16::MAX)];
        loop {
            let read = device.read_exact(&mut header).and_then(|()| {
                let len = capture::Header::decode(&header).len;
                device.read_exact(&mut payload[..usize::from(len)])
            });
            match read {
                Ok(()) => {}
                // The device closes the capture cleanly only when another client takes it over
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    eprintln!("(another client took the capture over)");
                    return Ok(());
                }
                Err(_) => break,
            }

            let header = capture::Header::decode(&header);
            let event = Event::decode(header.kind, &payload[..usize::from(header.len)]);
            // Stop when the output goes away (`| head`)
            if writeln!(out, "{}", capture_line(&header, &event))
                .and_then(|()| out.flush())
                .is_err()
            {
                return Ok(());
            }
        }
        eprintln!("(disconnected: the device may be restarting)");
    }
}

/// The line of a capture record.
fn capture_line(header: &capture::Header, event: &Event) -> String {
    let micros = header.time_us;
    let time = format!("{:>5}.{:06}", micros / 1_000_000, micros % 1_000_000);
    let channel = header.channel;
    match *event {
        Event::Serial(event) => match event {
            SerialEvent::Gap => format!("{time} {channel:>2} gap"),
            SerialEvent::Break => format!("{time} {channel:>2} break"),
            SerialEvent::Rx(byte) => format!("{time} {channel:>2} rx {byte:02x}"),
            SerialEvent::Tx(byte) => format!("{time} {channel:>2} tx {byte:02x}"),
            SerialEvent::Framing(raw) => format!("{time} {channel:>2} framing {raw:03x}"),
            SerialEvent::Parity(raw) => format!("{time} {channel:>2} parity {raw:03x}"),
        },
        Event::Can(event) => match event {
            CanEvent::Rx(id, data) => format!("{time} {channel:>2} can-rx {}", can_frame(id, data)),
            CanEvent::Tx(id, data) => format!("{time} {channel:>2} can-tx {}", can_frame(id, data)),
            CanEvent::Error(error) => match error.name() {
                Some(name) => format!("{time} {channel:>2} can-error {name}"),
                None => format!("{time} {channel:>2} can-error {:08x}", error.0),
            },
        },
        Event::Lost(count) => format!("{time}  - lost {count}"),
        Event::Unknown { kind, payload } => {
            format!("{time} {channel:>2} unknown-{kind} {}", hex(payload))
        }
    }
}

/// A CAN frame: its identifier, its length, its data.
fn can_frame(id: CanId, data: &[u8]) -> String {
    let mut line = if id.is_extended() {
        format!("{:08x}", id.id())
    } else {
        format!("{:03x}", id.id())
    };
    if id.is_remote() {
        line.push_str(" remote");
    } else {
        line.push_str(&format!(" [{}]", data.len()));
        for byte in data {
            line.push_str(&format!(" {byte:02x}"));
        }
    }
    line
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

/// Why a service could not be reached.
enum Unreachable {
    /// For now: the device is away, or restarting.
    Away(anyhow::Error),
    /// For good: the device does not speak a protocol this tool speaks.
    Refused(anyhow::Error),
}

impl Unreachable {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::Away(e) | Self::Refused(e) => e,
        }
    }
}

/// Connect to the service on `port`, which starts with the device's descriptor: the
/// connection, and the descriptor, of a protocol version this tool speaks.
fn connect_service(host: &str, port: u16) -> Result<(TcpStream, Descriptor), Unreachable> {
    let mut stream = connect(host, port).map_err(Unreachable::Away)?;
    let mut bytes = [0; device::LEN];
    let (prefix, _) = bytes
        .split_first_chunk_mut::<{ device::PREFIX_LEN }>()
        .unwrap();
    let read = stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .and_then(|()| stream.read_exact(prefix));
    let predates = || {
        anyhow::anyhow!(
            "{host} sent no descriptor: its firmware predates upkeep's protocol versions, so \
             install a newer one by wire"
        )
    };
    let away = |e: std::io::Error| {
        Unreachable::Away(anyhow::Error::new(e).context(format!("{host} closed the connection")))
    };
    match read {
        Ok(()) => {}
        // A firmware that waits for the client to speak first
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            return Err(Unreachable::Refused(predates()));
        }
        Err(e) => return Err(away(e)),
    }
    let version = Descriptor::version(prefix).ok_or_else(|| Unreachable::Refused(predates()))?;
    firmware::check_version(version, host).map_err(Unreachable::Refused)?;
    // The rest of the descriptor of that version
    let len = device::len(version).expect("the versions this tool speaks have a length");
    stream
        .read_exact(&mut bytes[device::PREFIX_LEN..len])
        .map_err(away)?;
    let descriptor = Descriptor::decode(&bytes[..len])
        .ok_or_else(|| Unreachable::Refused(anyhow::anyhow!("{host} sent a damaged descriptor")))?;
    stream
        .set_read_timeout(None)
        .map_err(|e| Unreachable::Away(e.into()))?;
    Ok((stream, descriptor))
}

/// Whether `firmware` may replace what `running` runs on `host`: a build of the same product.
fn check_product(host: &str, running: &Descriptor, firmware: &Firmware, force: bool) -> Result<()> {
    let build = &firmware.descriptor;
    let path = firmware.path.display();
    match (running.product, build.product) {
        (Some(runs), Some(built)) => ensure!(
            force || runs == built,
            "{host} runs {runs}, and {path} is a build of {built}; --force sends it anyway"
        ),
        // A firmware from before product keys: its Matter IDs are all it says of its product
        _ => ensure!(
            force || (running.vid, running.pid) == (build.vid, build.pid),
            "{host} runs product {:04x}:{:04x}, and {path} is a build of product \
             {:04x}:{:04x}; --force sends it anyway",
            running.vid,
            running.pid,
            build.vid,
            build.pid
        ),
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use upkeep_wire::capture::CanError;

    fn serial(channel: u8, event: SerialEvent) -> String {
        line(channel, event.into())
    }

    fn can(event: CanEvent) -> String {
        line(3, event.into())
    }

    fn line(channel: u8, event: Event) -> String {
        let header = capture::Header {
            time_us: 812_402_113,
            channel,
            kind: event.kind(),
            len: 0,
        };
        capture_line(&header, &event)
    }

    /// The lines are a format: decoders of a firmware's bus protocol read them.
    #[test]
    fn serial_lines() {
        assert_eq!(serial(1, SerialEvent::Gap), "  812.402113  1 gap");
        assert_eq!(serial(1, SerialEvent::Break), "  812.402113  1 break");
        assert_eq!(serial(1, SerialEvent::Rx(0xde)), "  812.402113  1 rx de");
        assert_eq!(serial(2, SerialEvent::Tx(0x0f)), "  812.402113  2 tx 0f");
        assert_eq!(
            serial(1, SerialEvent::Parity(0x3a5)),
            "  812.402113  1 parity 3a5"
        );
        assert_eq!(
            serial(1, SerialEvent::Framing(0x2)),
            "  812.402113  1 framing 002"
        );
        assert_eq!(line(0, Event::Lost(3)), "  812.402113  - lost 3");
    }

    #[test]
    fn can_lines() {
        assert_eq!(
            can(CanEvent::Rx(CanId::standard(0x123), &[1, 0xab])),
            "  812.402113  3 can-rx 123 [2] 01 ab"
        );
        assert_eq!(
            can(CanEvent::Tx(CanId::extended(0x18ff50e5), &[])),
            "  812.402113  3 can-tx 18ff50e5 [0]"
        );
        assert_eq!(
            can(CanEvent::Rx(CanId::standard(0x7).remote(), &[])),
            "  812.402113  3 can-rx 007 remote"
        );
        assert_eq!(
            can(CanEvent::Error(CanError::BUS_OFF)),
            "  812.402113  3 can-error bus-off"
        );
        assert_eq!(
            can(CanEvent::Error(CanError(0x140))),
            "  812.402113  3 can-error 00000140"
        );
        assert_eq!(
            line(
                3,
                Event::Unknown {
                    kind: 99,
                    payload: &[1, 2]
                }
            ),
            "  812.402113  3 unknown-99 0102"
        );
    }
}
