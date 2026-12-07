/*
 * The memory layout of an RP2350 board with 4 MiB of flash (the Pico 2 W), shared by the
 * bootloader and the firmware: both `memory.x` include it, and alias `FLASH` to their own
 * partition. For another flash size, change the lengths of ACTIVE and DFU (and the size in the
 * last assertion); keep the partitions and the symbols, which `upkeep` and `upkeep-cli` read.
 *
 * | partition        | size     |                                                         |
 * |------------------|----------|---------------------------------------------------------|
 * | BOOTLOADER       | 60 KiB   | embassy-boot: swaps in updates, rolls back failed ones  |
 * | FACTORY          | 4 KiB    | per-device data, written once (`upkeep provision`)      |
 * | BOOTLOADER_STATE | 4 KiB    | update state: none / swap pending / trial / revert      |
 * | ACTIVE           | 1948 KiB | the firmware that runs                                  |
 * | DFU              | 1952 KiB | the next firmware (or the previous one, after a swap)   |
 * | MATTER           | 128 KiB  | Matter state: fabrics, Wi-Fi credentials                |
 *
 * DFU is one page larger than ACTIVE, which the swap needs. Neither flashing the bootloader or
 * the firmware, nor a factory reset (which erases MATTER), touches FACTORY.
 */
MEMORY {
    BOOTLOADER       : ORIGIN = 0x10000000, LENGTH = 60K
    FACTORY          : ORIGIN = 0x1000F000, LENGTH = 4K
    BOOTLOADER_STATE : ORIGIN = 0x10010000, LENGTH = 4K
    ACTIVE           : ORIGIN = 0x10011000, LENGTH = 1948K
    DFU              : ORIGIN = 0x101F8000, LENGTH = 1952K
    MATTER           : ORIGIN = 0x103E0000, LENGTH = 128K

    /*
     * RAM consists of 8 banks, SRAM0-SRAM7, with a striped mapping. SRAM8 and SRAM9 are
     * directly mapped.
     */
    RAM   : ORIGIN = 0x20000000, LENGTH = 512K
    SRAM8 : ORIGIN = 0x20080000, LENGTH = 4K
    SRAM9 : ORIGIN = 0x20081000, LENGTH = 4K
}

ASSERT(ORIGIN(FACTORY) == ORIGIN(BOOTLOADER) + LENGTH(BOOTLOADER), "layout: gap after BOOTLOADER");
ASSERT(ORIGIN(BOOTLOADER_STATE) == ORIGIN(FACTORY) + LENGTH(FACTORY), "layout: gap after FACTORY");
ASSERT(ORIGIN(ACTIVE) == ORIGIN(BOOTLOADER_STATE) + LENGTH(BOOTLOADER_STATE), "layout: gap after BOOTLOADER_STATE");
ASSERT(ORIGIN(DFU) == ORIGIN(ACTIVE) + LENGTH(ACTIVE), "layout: gap after ACTIVE");
ASSERT(LENGTH(DFU) == LENGTH(ACTIVE) + 4K, "layout: DFU must be one page larger than ACTIVE");
ASSERT(ORIGIN(MATTER) == ORIGIN(DFU) + LENGTH(DFU), "layout: gap after DFU");
ASSERT(ORIGIN(MATTER) + LENGTH(MATTER) == 0x10400000, "layout: not 4 MiB");

/* Offsets in flash (not addresses), for embassy-boot's `from_linkerfile` and for `main.rs` */
__bootloader_state_start = ORIGIN(BOOTLOADER_STATE) - ORIGIN(BOOTLOADER);
__bootloader_state_end = ORIGIN(BOOTLOADER_STATE) + LENGTH(BOOTLOADER_STATE) - ORIGIN(BOOTLOADER);
__bootloader_active_start = ORIGIN(ACTIVE) - ORIGIN(BOOTLOADER);
__bootloader_active_end = ORIGIN(ACTIVE) + LENGTH(ACTIVE) - ORIGIN(BOOTLOADER);
__bootloader_dfu_start = ORIGIN(DFU) - ORIGIN(BOOTLOADER);
__bootloader_dfu_end = ORIGIN(DFU) + LENGTH(DFU) - ORIGIN(BOOTLOADER);
__matter_start = ORIGIN(MATTER) - ORIGIN(BOOTLOADER);
__matter_end = ORIGIN(MATTER) + LENGTH(MATTER) - ORIGIN(BOOTLOADER);
__factory_start = ORIGIN(FACTORY) - ORIGIN(BOOTLOADER);
__factory_end = ORIGIN(FACTORY) + LENGTH(FACTORY) - ORIGIN(BOOTLOADER);

/*
 * RAM that survives a restart, at the same address in every firmware: the crash record of the
 * `upkeep` crate, for the next boot (perhaps of the firmware an update rolled back to) to report.
 * Neither the bootloader nor the firmware use SRAM8 (their stacks end below it).
 */
__upkeep_crash = ORIGIN(SRAM8);
