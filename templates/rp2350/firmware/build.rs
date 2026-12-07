//! Puts `memory.x` and the bootloader's `layout.x` on the linker search path, sets the linker
//! scripts, and checks that there is a key to verify firmware updates with.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    for script in ["memory.x", "../bootloader/layout.x"] {
        let name = Path::new(script).file_name().unwrap();
        fs::copy(script, out.join(name)).unwrap();
        println!("cargo:rerun-if-changed={script}");
    }
    println!("cargo:rustc-link-search={}", out.display());

    println!("cargo:rustc-link-arg-bins=--nmagic");
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    println!("cargo:rustc-link-arg-bins=-Tdefmt.x");

    // `main.rs` includes it
    let key = "../keys/update.pub";
    println!("cargo:rerun-if-changed={key}");
    if !Path::new(key).exists() {
        panic!(
            "No firmware update key ({key}). Create one with \
             `upkeep keygen --keys keys` (from the repository root)."
        );
    }
}
