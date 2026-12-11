#!/bin/sh
# The runner of `cargo run`: flash the firmware ($1, the ELF) over the USB serial with espflash,
# with the partition table, the ESP-IDF bootloader, and the OTA data erased (so the new firmware,
# in ota_0, is the one that boots, whatever an update selected); then show its log over the USB
# JTAG with probe-rs (RTT). ESPFLASH_PORT picks the serial port, if there are several.
# The app partition is named: by default espflash writes the app to the partition named
# `factory`, which in this layout is the device's own data (4 KiB, `upkeep provision`).
set -e
cd "$(dirname "$0")"
espflash flash --chip esp32c6 --partition-table partitions.csv --target-app-partition ota_0 --erase-parts otadata "$1"
exec probe-rs attach --chip esp32c6 --always-print-stacktrace "$1"
