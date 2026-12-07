# upkeep

Upkeep of Embassy + rs-matter devices over the network, next to Matter, on Wi-Fi or Thread:
the log, signed firmware updates that roll back when they fail, crash reports, factory reset,
the device's own Matter pairing code, and a capture of the buses the device drives (serial or
CAN). The firmware side is a `no_std` crate; the host side a command, `upkeep`.

| path | what |
|---|---|
| `upkeep/` | The firmware crate (`upkeep`): the `defmt` logger to RTT and to the network, updates (embassy-boot, or the OTA slots of the ESP-IDF bootloader), crash reports, factory reset, commissioning data, node diagnostics, the bus capture, and `Services`, the user task of the Matter stack that serves them over `embassy-net` or OpenThread. |
| `cli/` | The host tool (package `upkeep-cli`, command `upkeep`): `keygen`, `provision`, `update`, `log`, `capture`. |
| `wire/` | `upkeep-wire`: the wire formats both sides share (`no_std`, host tested). |
| `templates/` | What a firmware copies for its board: the RP2350 bootloader, linker scripts and flash layout; the ESP32-C6 partition table and `cargo run` runner. |

## In a firmware

```toml
[dependencies]
upkeep = { git = "…/upkeep", rev = "…", features = ["cortex-m", "embassy-boot", "capture"] }
```

Features: the platform, `cortex-m` (RP2350) or `esp` (ESP32 chips, with esp-hal; the firmware
picks the chip); the bootloader, `embassy-boot` (with `cortex-m`; with `esp` it is ESP-IDF's);
`openthread` to serve over Thread too; `capture` for the bus capture.

Copy the `[patch.crates-io]` section of this repository's `Cargo.toml`, and the git revisions
of its `[workspace.dependencies]`, into the firmware's workspace: Cargo only applies the patches
of the workspace it builds, and the firmware must build Embassy, rs-matter and esp-hal at the
revisions `upkeep` is written for (its bootloader too, which must agree with `upkeep` on
embassy-boot's update state). Patch what the firmware uses besides at the same revisions: its
executor (`embassy-executor`, `embassy-time-queue-utils`; `esp-rtos` on the ESP32 chips).

The firmware says what it is, once:

```rust
upkeep::device!(upkeep::Board::RP2350, DEV_DET.vid, DEV_DET.pid);
```

its board, and the Matter vendor and product IDs it introduces itself with. `upkeep provision`
puts them in the QR code, and `upkeep update` only sends a build of the same board and product
to a device. Then the board glue: `upkeep::logger::init()` first, `upkeep::crash::init`, the
watchdog, the shared flash, an `update::Updater` on the bootloader's `Slots`, the factory reset
button, and `services::Services` as the user task of the Matter stack. A device with buses
records them with `upkeep::capture::record`, one channel per bus.

### Boards

| `Board` | scheme | templates |
|---|---|---|
| `RP2350` | embassy-boot, partitions in the linker script; provisioned over a debug probe (probe-rs) | `templates/rp2350`: `bootloader/` (with `layout.x`, the flash layout it and the firmware share), and the firmware's `memory.x`, `build.rs`, `.cargo/config.toml` |
| `ESP32C6` | the ESP-IDF bootloader, partitions in its partition table; provisioned over the USB serial (espflash) | `templates/esp32c6/firmware`: `partitions.csv`, `run.sh` (the `cargo run` runner), `build.rs`, `.cargo/config.toml` |

The layout keeps the partitions and symbols of the template (FACTORY, MATTER, and on the RP2350
BOOTLOADER_STATE, ACTIVE, DFU and `__upkeep_crash`); their sizes are the firmware's. The RP2350
bootloader's `FLASH_SIZE` must match the flash.

A new board is a new `Board` constant (`wire/src/device.rs`) and an entry in the host tool's
registry (`cli/src/boards.rs`): another chip on a known scheme (another ESP32 with OTA slots,
say) is only that, and templates; another scheme also needs its image and provisioning in the
host tool, and in the firmware crate a platform feature (restart, panic handler, crash record)
and an `update::Slots` for its bootloader.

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
- **`upkeep update HOST`**: signs the build (Ed25519 over the SHA-512 of the image) and sends
  it; the device writes it next to the running firmware, checks the signature, and restarts into
  it. The new firmware runs on trial, and confirms itself once it is back on the network; if it
  crashes, hangs, or does not get there within 5 minutes, the previous one comes back. TCP
  19022.
- **`upkeep capture HOST --channels 1,2 [--passive]`**: the buses, one line per event, below
  any framing; `--passive` asks the firmware not to transmit on them meanwhile. TCP 19023.

  ```text
    812.402113  1 gap
    812.424087  1 rx de
    812.531560  1 parity 3a5
    813.020007  1 tx df
    813.100000  3 can-rx 18ff50e5 [8] 01 02 03 04 05 06 07 08
    813.100250  3 can-tx 123 [2] 00 ff
    813.200000  3 can-error 00000040
    813.300000  - lost 12
  ```

Crashes: a panic or a fault restarts the device, and the next boot (perhaps of the firmware an
update rolled back to) logs what it was, as does every new log connection.

## Protocols

The formats are in `upkeep-wire`. The update and capture services start every connection with
the device's descriptor: magic `UPKD`, the protocol version, the board, the vendor and product
IDs; the same bytes are the `UPKEEP_DEVICE` symbol of the ELF. The host tool checks the version
before it says anything, and refuses devices that speak a version it does not. An update
header starts with `UPKU`; the commissioning record with `UPKCOMM1`. Capture records carry
their payload length, so clients skip kinds they do not know. A change to either protocol is a
new `upkeep_wire::VERSION`, and a host tool that speaks the versions in use.

## Tests

`cargo test` (the wire formats, the host tool). The firmware crate builds for a target, with
the platform features a firmware would pick (its own, and rs-matter-embassy's):

```sh
cargo check -p upkeep --target thumbv8m.main-none-eabihf --features \
    cortex-m,embassy-boot,capture,rs-matter-embassy/trouble,rs-matter-embassy/rp,rs-matter-embassy/rp235xa,rs-matter-embassy/rustcrypto
```

For the ESP32 chips it builds in a firmware, which picks the chip.
