//! The board registry: what the host tool does for each [`Board`] that firmwares say they are
//! (`upkeep::device!`). A board is a chip and the way it boots: a new chip on a known scheme is
//! one more entry in [`BOARDS`]; a new scheme is one more [`Scheme`], with its image, its
//! provisioning and its templates.

use upkeep_wire::device::Board;

/// What the host tool knows of a board.
pub struct Spec {
    pub board: Board,
    pub name: &'static str,
    /// The ELF machine of its firmware builds.
    pub machine: u16,
    pub scheme: Scheme,
}

/// How a board boots, takes updates, and is reached for provisioning.
pub enum Scheme {
    /// The embassy-boot bootloader, with the partitions of the linker script (`layout.x`): the
    /// offsets in flash of `__bootloader_active_start` etc., the flash mapped at `flash_base`. An
    /// update is the image of the ACTIVE partition, which the bootloader swaps in. Provisioned
    /// through a debug probe, with probe-rs (`probe_chip`, as probe-rs names it).
    EmbassyBoot {
        flash_base: u64,
        probe_chip: &'static str,
    },
    /// The ESP-IDF bootloader, with the partitions of the partition table. An update is the ESP
    /// app image of the build (espflash makes it), for an OTA slot. Provisioned over the USB
    /// serial, with espflash (`chip`, as espflash names it).
    EspIdf { chip: &'static str },
}

pub const BOARDS: &[Spec] = &[
    Spec {
        board: Board::RP2350,
        name: "RP2350",
        machine: object::elf::EM_ARM,
        scheme: Scheme::EmbassyBoot {
            flash_base: 0x1000_0000,
            probe_chip: "RP235x",
        },
    },
    Spec {
        board: Board::ESP32C6,
        name: "ESP32-C6",
        machine: object::elf::EM_RISCV,
        scheme: Scheme::EspIdf { chip: "esp32c6" },
    },
];

/// What the host tool knows of `board`, if this version knows it.
pub fn spec(board: Board) -> Option<&'static Spec> {
    BOARDS.iter().find(|spec| spec.board == board)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_entry_per_board() {
        for (i, spec) in BOARDS.iter().enumerate() {
            assert!(
                BOARDS[i + 1..]
                    .iter()
                    .all(|other| other.board != spec.board),
                "{} twice",
                spec.name
            );
        }
    }
}
