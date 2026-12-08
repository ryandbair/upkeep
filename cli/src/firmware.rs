//! A firmware build: its ELF, what it says it is (its descriptor), and the update image made of
//! it.

use std::ffi::OsStr;
use std::fs;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use object::read::elf::{ElfFile32, FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSection, ObjectSymbol, elf};
use upkeep_wire::device::{self, Descriptor};

use crate::boards::{self, Scheme, Spec};

/// The protocol versions this tool speaks: version 1 for the devices that still run a firmware
/// from before product keys.
pub const VERSIONS: RangeInclusive<u16> = 1..=upkeep_wire::VERSION;

pub struct Firmware {
    pub path: PathBuf,
    pub elf: Vec<u8>,
    pub descriptor: Descriptor,
    pub spec: &'static Spec,
}

impl Firmware {
    /// The firmware build at `path`.
    pub fn read(path: &Path) -> Result<Self> {
        let elf = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let file = ElfFile32::<Endianness>::parse(&*elf).context("not an ELF file")?;

        let symbol = file
            .symbols()
            .find(|symbol| symbol.name() == Ok(device::SYMBOL))
            .with_context(|| {
                format!(
                    "no {} in {}: not a firmware using upkeep, or one that does not say what it \
                     is (`upkeep::device!`)",
                    device::SYMBOL,
                    path.display()
                )
            })?;
        let section = symbol
            .section_index()
            .and_then(|index| file.section_by_index(index).ok())
            .context("the descriptor is in no section of the ELF")?;
        let offset = (symbol.address() - section.address()) as usize;
        let data = section.data()?.get(offset..).unwrap_or_default();
        let damaged = || anyhow::anyhow!("the descriptor in {} is damaged", path.display());
        let prefix = data.first_chunk().ok_or_else(damaged)?;
        let version = Descriptor::version(prefix).ok_or_else(damaged)?;
        check_version(version, &path.display().to_string())?;
        let descriptor = device::len(version)
            .and_then(|len| data.get(..len))
            .and_then(Descriptor::decode)
            .ok_or_else(damaged)?;

        let spec = board(&descriptor)?;
        let machine = file.elf_header().e_machine(file.endian());
        ensure!(
            machine == spec.machine,
            "{} says it is for the {}, but its ELF is for machine {machine}",
            path.display(),
            spec.name
        );

        Ok(Self {
            path: path.to_owned(),
            elf,
            descriptor,
            spec,
        })
    }

    /// The value of `name`, a symbol of the linker script, in the ELF.
    pub fn symbol(&self, name: &str) -> Result<u64> {
        let file = ElfFile32::<Endianness>::parse(&*self.elf)?;
        file.symbols()
            .find(|symbol| symbol.name() == Ok(name))
            .map(|symbol| symbol.address())
            .with_context(|| {
                format!(
                    "no {name} in {}: its linker script is not upkeep's (see its templates)",
                    self.path.display()
                )
            })
    }

    /// The update image of the firmware: what its bootloader takes.
    pub fn image(&self) -> Result<Vec<u8>> {
        match self.spec.scheme {
            Scheme::EmbassyBoot { flash_base, .. } => self.partition_image(flash_base),
            Scheme::EspIdf { chip } => self.esp_image(chip),
        }
    }

    /// The image of the ACTIVE partition that the ELF loads: its loadable segments, at their load
    /// addresses, from the start of the partition (in flash mapped at `flash_base`).
    fn partition_image(&self, flash_base: u64) -> Result<Vec<u8>> {
        let file = ElfFile32::<Endianness>::parse(&*self.elf)?;
        let start = flash_base + self.symbol("__bootloader_active_start")?;
        let end = flash_base + self.symbol("__bootloader_active_end")?;

        let endian = file.endian();
        let mut image = Vec::new();
        for segment in file.elf_header().program_headers(endian, &*self.elf)? {
            if segment.p_type(endian) != elf::PT_LOAD || segment.p_filesz(endian) == 0 {
                continue;
            }
            let address = u64::from(segment.p_paddr(endian));
            let data = segment
                .data(endian, &*self.elf)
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

    /// The ESP-IDF app image of the ELF, as `espflash save-image` makes it: what an OTA slot
    /// holds.
    fn esp_image(&self, chip: &str) -> Result<Vec<u8>> {
        let path = temp_path("image");
        let result = espflash(&[
            OsStr::new("save-image"),
            OsStr::new("--chip"),
            OsStr::new(chip),
            self.path.as_os_str(),
            path.as_os_str(),
        ])
        .and_then(|()| fs::read(&path).context("espflash made no image"));
        fs::remove_file(&path).ok();
        result
    }
}

/// Fail unless this tool speaks protocol `version`, of `what`.
pub fn check_version(version: u16, what: &str) -> Result<()> {
    if version > *VERSIONS.end() {
        bail!(
            "{what} speaks upkeep protocol version {version}, newer than this tool's \
             ({VERSIONS:?}): update upkeep-cli"
        );
    }
    ensure!(
        VERSIONS.contains(&version),
        "{what} speaks upkeep protocol version {version}, which this tool no longer speaks \
         ({VERSIONS:?}): use an older upkeep-cli, or update its firmware"
    );
    Ok(())
}

/// What the tool knows of the board of `descriptor`.
pub fn board(descriptor: &Descriptor) -> Result<&'static Spec> {
    boards::spec(descriptor.board).with_context(|| {
        format!(
            "board {} is not one this upkeep-cli knows: update it",
            descriptor.board.0
        )
    })
}

/// Run espflash, the tool for the ESP32 chips, with `args`.
pub fn espflash(args: &[&OsStr]) -> Result<()> {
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
pub fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("upkeep-{name}-{}.bin", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(check_version(upkeep_wire::VERSION, "x").is_ok());
        let newer = check_version(upkeep_wire::VERSION + 1, "x").unwrap_err();
        assert!(newer.to_string().contains("update upkeep-cli"));
        assert!(check_version(0, "x").is_err());
    }
}
