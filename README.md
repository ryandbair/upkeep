# upkeep

Upkeep of Embassy + rs-matter devices over the network, next to Matter, on Wi-Fi or Thread:
the log, signed firmware updates that roll back when they fail, crash reports, a watchdog,
factory reset, the device's own Matter pairing code, and a capture of the buses the device
drives (serial or CAN). The firmware side is a `no_std` crate; the host side a command,
`upkeep`.

| path | what |
|---|---|
| `upkeep/` | The firmware crate (`upkeep`): the `defmt` logger to RTT and to the network, updates (embassy-boot, or the OTA slots of the ESP-IDF bootloader), the watchdog, crash reports, factory reset, commissioning data, node diagnostics, the bus capture, and `Services`, the user task of the Matter stack that serves them over `embassy-net` or OpenThread. |
| `cli/` | The host tool (package `upkeep-cli`, command `upkeep`): `keygen`, `provision`, `update`, `log`, `capture`, `pins`. |
| `wire/` | `upkeep-wire`: the wire formats both sides share (`no_std`, host tested). |
| `templates/` | What a firmware copies for its board: the RP2350 bootloader, linker scripts and flash layout; the ESP32-C6 partition table and `cargo run` runner. |
| `pins.toml` | The revisions of Embassy, rs-matter, esp-hal and OpenThread that upkeep is written for, which every firmware's workspace carries (`upkeep pins`). |

## In a firmware

```toml
[dependencies]
upkeep = { git = "…/upkeep", rev = "…", features = ["cortex-m", "embassy-boot", "capture"] }
```

Features: the platform, `cortex-m` (RP2350) or `esp32c6` (with esp-hal); the bootloader,
`embassy-boot` with `cortex-m` (on the ESP32 chips it is ESP-IDF's); `openthread` to serve over
Thread too; `capture` for the bus capture.

The workspace carries upkeep's pins: the git revisions of its dependencies, and the
`[patch.crates-io]` to them, as Cargo only applies the patches of the workspace it builds. The
host tool writes them, from the `pins.toml` of the upkeep the workspace builds, and checks
them:

```sh
upkeep pins            # in the firmware's workspace: write them into its Cargo.toml
upkeep pins --check    # fail if they are not upkeep's (CI, after a change of upkeep)
```

It gives the dependencies the workspace declares (`rs-matter-embassy`, `embassy-sync`, a
bootloader's `embassy-boot-rp`) their pinned revision, and adds the patches of the crates its
`Cargo.lock` has; the rest of the `Cargo.toml` stays as it is.

The firmware says what it is, once:

```rust
upkeep::device!(upkeep::Board::RP2350, "acme-dehumidifier", DEV_DET.vid, DEV_DET.pid);
```

its board; its product key, a name (1 to 32 letters, digits, `-`, `_`, `.`) that every build of
the product has, and no other product; and the Matter vendor and product IDs it introduces
itself with, which `upkeep provision` puts in the QR code. `upkeep update` only sends a build of
the same product and board to a device: the Matter IDs cannot tell products apart, since devices
that are not certified all have the test ones (0xFFF1, 0x8001).

Then the board glue, which is short:

```rust
upkeep::logger::init();                                   // first: the log
let reset = upkeep::esp::Reset::read();                   // RP2350: the chip's watchdog
upkeep::crash::init(BANNER, reset.restart());             // what ended the previous run
let watchdog = upkeep::esp::Watchdog::start(p.RTC_TIMER, WATCHDOG_TIMEOUT);
spawner.spawn(unwrap!(watchdog_task(watchdog)));         // watchdog.run(): feeds it, runs the trial

let mut flash = upkeep::esp::Flash::new(p.FLASH);         // RP2350: the partitions of layout.x
let (factory, matter) = (flash.factory(), flash.matter());
let updater = UPDATER.init(Updater::new(EspOta::new(flash), UPDATE_KEY));
let updated = updater.boot_state().await == Boot::Trial;

let mut jumper = Jumper::new("MTDO", || mtdo.is_low());   // in the factory reset task
upkeep::factory_reset::run(|| jumper.held() || boot.is_low(), matter_partition).await;

let dev_comm = upkeep::commissioning::load(&mut factory_partition, RECORD.take()).await;
let boot_reason = upkeep::diagnostics::boot_reason(updated, reset.by_watchdog(), reset.boot_reason());
// …and `Services { updater }` as the user task of the Matter stack, next to
// `upkeep::diagnostics::persist`.
```

On the RP2350 the firmware feeds embassy-rp's watchdog, which the bootloader started, with
`upkeep::watchdog::run(timeout, || watchdog.feed(timeout))`, and maps the chip's reset reason to
Matter's itself. A device with buses records them with `upkeep::capture::record`, one channel
per bus, at the lowest level its firmware sees: a serial bus its characters (`SerialEvent`:
breaks, gaps and character errors too), a CAN bus its frames (`CanEvent`), whose errors are
`CanError`s, with the same codes on every board. Protocols above those (LIN, a device's own
frames) are for decoders of the capture.

### Boards

| `Board` | scheme | templates |
|---|---|---|
| `RP2350` | embassy-boot, partitions in the linker script; provisioned over a debug probe (probe-rs) | `templates/rp2350`: `bootloader/` (with `layout.x`, the flash layout it and the firmware share), and the firmware's `memory.x`, `build.rs`, `.cargo/config.toml` |
| `ESP32C6` | the ESP-IDF bootloader, partitions in its partition table; provisioned over the USB serial (espflash) | `templates/esp32c6/firmware`: `partitions.csv`, `run.sh` (the `cargo run` runner), `build.rs`, `.cargo/config.toml` |

The layout keeps the partitions and symbols of the template (FACTORY, MATTER, and on the RP2350
BOOTLOADER_STATE, ACTIVE, DFU, `__upkeep_crash` and `__upkeep_image_len`, the end of the image,
which the firmware hashes to tell what it runs); their sizes are the firmware's. The update
slot (ACTIVE on the RP2350, each OTA slot on the ESP32-C6) bounds the firmware: on the RP2350
the linker refuses a firmware that does not fit, and `upkeep update` refuses an image that does
not fit the device's slot, and warns from 90 %. The layout of a device in use only changes by
wire, so leave room. The RP2350 bootloader's `FLASH_SIZE` must match the flash.

A new board is a new `Board` constant (`wire/src/device.rs`) and an entry in the host tool's
registry (`cli/src/boards.rs`): another chip on a known scheme (another ESP32 with OTA slots,
say) is only that, a chip feature, and templates; another scheme also needs its image and
provisioning in the host tool, and in the firmware crate a platform feature (restart, panic
handler, crash record) and an `update::Slots` for its bootloader.

## The host tool

```sh
cargo install --locked --path cli      # or --git …
upkeep keygen --keys keys              # once per product: the update signing key pair
```

The firmware has `keys/update.pub` built in; keep `keys/update.key`, without which devices only
take updates by wire. Tell the tool where the firmware build and the keys are:

```sh
export UPKEEP_ELF=$PWD/target/thumbv8m.main-none-eabihf/release/my-firmware
export UPKEEP_KEYS=$PWD/keys
```

The device logs its host name when it gets on the network (`Host name 2CCF67BB03FB0000.local`:
on Wi-Fi its MAC, which the Matter mDNS responder publishes; on Thread its extended address,
which the border router publishes), and its addresses.

- **`upkeep provision`**: once per device, with the firmware running, over the probe or the USB
  serial as its board wants: a random passcode and discriminator; the passcode's SPAKE2+
  verifier goes to the FACTORY partition (kept by installs, updates and factory resets), the
  QR code to `pairing-<code>.svg`. Keep that file: the device cannot give the code back.
  `--force` gives a provisioned device a new code. A device that was not provisioned takes the
  Matter test passcode, and says so in its log.
- **`upkeep log HOST`**: the log, decoded with the ELF, from the recent history (16 KiB) on;
  reconnects across restarts. One client at a time. TCP 19021, which `defmt-print tcp` reads
  too.
- **`upkeep update HOST`**: checks that the build is of the product and board the device runs,
  and that it fits the device's update slot (it says how full the slot gets); signs it (Ed25519
  over the SHA-512 of the image) and sends it, compressed (deflate): as a delta (bsdiff) from the
  image the device runs, when it has that image and the delta is smaller, else whole. A small
  change to a firmware makes a delta of 1 to 3 % of the image, where the whole image compresses
  to about 65 %. The device applies it as it arrives, next to the running firmware, checks the
  signature of the result, and restarts into it. The new firmware runs on trial, and confirms
  itself once it is back on the network: its link up (the IPv6 link-local address is all Matter
  needs; DHCPv4 is not), or attached to the Thread network. If it crashes, hangs, or does not
  get there within 5 minutes, the previous one comes back. TCP 19022.

  The tool keeps every image it sends, by the ID the device reports of the one it runs, in
  `~/.local/share/upkeep/images` (`UPKEEP_IMAGES`, `--images`): a device it never updated (one
  flashed by wire) gets the whole image, unless `--base ELF` gives the build it runs. `--full`
  sends the whole image anyway.
- **`upkeep capture HOST --channels 1,2 [--passive]`**: the buses, one line per event, below
  any framing; `--passive` asks the firmware not to transmit on them meanwhile. TCP 19023.

  ```text
    812.402113  1 gap
    812.424087  1 rx de
    812.531560  1 parity 3a5
    812.600000  1 break
    813.020007  1 tx df
    813.100000  3 can-rx 18ff50e5 [8] 01 02 03 04 05 06 07 08
    813.100250  3 can-tx 123 [2] 00 ff
    813.200000  3 can-error no-ack
    813.300000  - lost 12
  ```

  Serial buses: `framing` and `parity` show the raw bits of the bad character (0 where the
  receiver does not tell them); a character of all zero bits, stop bit included, is a `break`.
  CAN errors are named: `bus-off`, `no-ack`, `invalid-frame`, `overrun`, `bit`, `stuff`, `crc`,
  `form`, `error-passive`, `tx-timeout`, `other`; codes a board defines itself (from 0x100) show
  in hex.
- **`upkeep pins [WORKSPACE] [--check]`**: upkeep's pins, in a firmware's workspace (above).

Crashes: a panic or a fault restarts the device, and the next boot (perhaps of the firmware an
update rolled back to) logs what it was, as does every new log connection.

## Protocols

The formats are in `upkeep-wire`. The update and capture services start every connection with
the device's descriptor: magic `UPKD`, the protocol version, the board, the Matter vendor and
product IDs, the product key; the same bytes are the `UPKEEP_DEVICE` symbol of the ELF. The
update service follows it with the capacity of the update slot, and what the device runs: the
length and ID of its image (an ESP app image's appended SHA-256; else the start of the image's
SHA-512, which the device hashes once per boot). The host tool checks the version before it
says anything, and refuses devices that speak a version it does not. An update header starts
with `UPKU`, and says what its payload is: the image, raw deflate, or a bsdiff delta from the
running image, raw deflate; deflate with a 4 KiB window, which is what the device's decoder
(14.5 KiB of RAM) looks back. The commissioning record starts with `UPKCOMM1`. Capture records
carry their payload length, so clients skip kinds they do not know.

A change to either protocol is a new `upkeep_wire::VERSION`, and a host tool that speaks the
versions in use. Version 2 added the product key and the slot capacity, version 3 what the
device runs and the compressed payloads; the host tool still speaks versions 1 and 2 (the image
as it is), and checks the Matter IDs of a device that has no product key.

## Tests

`cargo test` (the wire formats, the host tool, and that this workspace has its own pins). The
firmware crate builds for a target, with the platform features a firmware would pick (its own,
and rs-matter-embassy's):

```sh
cargo check -p upkeep --target thumbv8m.main-none-eabihf --features \
    cortex-m,embassy-boot,capture,rs-matter-embassy/trouble,rs-matter-embassy/rp,rs-matter-embassy/rp235xa,rs-matter-embassy/rustcrypto
```

For the ESP32-C6 it builds in a firmware, whose esp-hal features it shares.
