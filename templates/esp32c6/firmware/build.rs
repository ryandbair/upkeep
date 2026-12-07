//! Sets the linker scripts, and checks that there is a key to verify firmware updates with.

use std::path::Path;

fn main() {
    println!("cargo:rustc-link-arg-bins=-Tlinkall.x");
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
