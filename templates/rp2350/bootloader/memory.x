/*
 * The bootloader runs from the BOOTLOADER partition, at the start of the flash, where the boot
 * ROM looks for an image: see `layout.x`.
 */
INCLUDE layout.x
REGION_ALIAS("FLASH", BOOTLOADER);

SECTIONS {
    /* ### Boot ROM info
     *
     * Goes after .vector_table, to keep it in the first 4K of flash
     * where the Boot ROM (and picotool) can find it
     */
    .start_block : ALIGN(4)
    {
        __start_block_addr = .;
        KEEP(*(.start_block));
        KEEP(*(.boot_info));
    } > FLASH

} INSERT AFTER .vector_table;

_stext = ALIGN(ADDR(.start_block) + SIZEOF(.start_block), ALIGNOF(.text));

SECTIONS {
    /* ### Boot ROM extra info
     *
     * Goes after everything in our program, so it can contain a signature.
     */
    .end_block : ALIGN(4)
    {
        __end_block_addr = .;
        KEEP(*(.end_block));
    } > FLASH

} INSERT AFTER .uninit;

PROVIDE(start_to_end = __end_block_addr - __start_block_addr);
PROVIDE(end_to_start = __start_block_addr - __end_block_addr);

SECTIONS {
    /* An erased update state, written with the bootloader: a freshly flashed bootloader boots
     * ACTIVE as it is, whatever the flash held before.
     */
    .bootloader_state : {
        FILL(0xFFFFFFFF);
        BYTE(0xFF);
        . = ORIGIN(BOOTLOADER_STATE) + LENGTH(BOOTLOADER_STATE);
    } > BOOTLOADER_STATE
} INSERT AFTER .end_block;
