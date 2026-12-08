//! `upkeep pins`: upkeep's dependency pins, in a firmware's workspace.
//!
//! upkeep is written for one revision each of Embassy, rs-matter, rs-matter-embassy, esp-hal and
//! OpenThread, which come from git, and to which crates.io's crates are patched. Cargo only
//! applies the patches of the workspace it builds, so a firmware's workspace carries them too.
//! `pins.toml`, at the root of upkeep's repository, says what they are; this writes them into
//! the workspace's `Cargo.toml`, keeping the rest of it as it is:
//!
//! - a dependency of its `[workspace.dependencies]` that `pins.toml` names takes the git
//!   repository and revision of the pin (its features and other keys stay);
//! - a patch of `pins.toml` for a crate that the workspace's `Cargo.lock` has is in its
//!   `[patch.crates-io]`;
//! - any other git dependency or patch from a repository that `pins.toml` pins takes its
//!   revision.
//!
//! The `pins.toml` is that of the upkeep the workspace builds, which `cargo metadata` finds, so
//! the pins follow the revision of upkeep.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use toml_edit::{DocumentMut, InlineTable, Item, Table, TableLike, value};

/// The tables of `pins.toml`, as they are in a workspace's `Cargo.toml`.
const DEPENDENCIES: [&str; 2] = ["workspace", "dependencies"];
const PATCHES: [&str; 2] = ["patch", "crates-io"];

pub fn pins(workspace: &Path, check: bool) -> Result<()> {
    let manifest_path = workspace.join("Cargo.toml");
    let pins_path = pins_of(&manifest_path)?;
    let pins = parse(&pins_path)?;
    let mut manifest = parse(&manifest_path)?;
    let lock_path = workspace.join("Cargo.lock");
    let lock = fs::read_to_string(&lock_path)
        .with_context(|| format!("reading {}", lock_path.display()))?;

    let changes = sync(&pins, &mut manifest, &locked(&lock)?)?;
    let (manifest_name, pins_name) = (manifest_path.display(), pins_path.display());
    if changes.is_empty() {
        println!("{manifest_name} has upkeep's pins ({pins_name})");
        return Ok(());
    }
    println!("{manifest_name} differs from upkeep's pins ({pins_name}):");
    for change in &changes {
        println!("  {change}");
    }
    if check {
        bail!("{manifest_name} does not have upkeep's pins: `upkeep pins` writes them");
    }
    fs::write(&manifest_path, manifest.to_string())
        .with_context(|| format!("writing {manifest_name}"))?;
    println!("Wrote {manifest_name}; Cargo updates its Cargo.lock on the next build");
    Ok(())
}

/// The `pins.toml` of the upkeep that the workspace of `manifest` builds.
fn pins_of(manifest: &Path) -> Result<PathBuf> {
    let output = Command::new(std::env::var_os("CARGO").unwrap_or("cargo".into()))
        .args(["metadata", "--format-version", "1", "--manifest-path"])
        .arg(manifest)
        .output()
        .context("cannot run cargo")?;
    ensure!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("unexpected cargo metadata output")?;

    // The firmware crate is in the repository's `upkeep/`, next to `pins.toml`
    metadata["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|package| package["name"] == "upkeep")
        .filter_map(|package| package["manifest_path"].as_str())
        .filter_map(|path| Some(Path::new(path).parent()?.parent()?.join("pins.toml")))
        .find(|pins| pins.is_file())
        .with_context(|| format!("{} does not build upkeep", manifest.display()))
}

fn parse(path: &Path) -> Result<DocumentMut> {
    fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?
        .parse()
        .with_context(|| format!("parsing {}", path.display()))
}

/// The names of the packages in `lock`, a `Cargo.lock`.
fn locked(lock: &str) -> Result<BTreeSet<String>> {
    let lock: DocumentMut = lock.parse().context("parsing Cargo.lock")?;
    let packages = lock
        .get("package")
        .and_then(Item::as_array_of_tables)
        .context("no packages in Cargo.lock")?;
    Ok(packages
        .iter()
        .filter_map(|package| package.get("name")?.as_str())
        .map(str::to_owned)
        .collect())
}

/// Give `manifest` the pins of `pins`, for a workspace whose `Cargo.lock` has the packages
/// `locked`: what changed, one line each.
fn sync(
    pins: &DocumentMut,
    manifest: &mut DocumentMut,
    locked: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let dependencies = sources(pins, DEPENDENCIES)?;
    let patches = sources(pins, PATCHES)?;

    // The revision of each repository
    let mut revisions = BTreeMap::new();
    for (_, source) in dependencies.iter().chain(&patches) {
        let rev = revisions.entry(source.git.as_str()).or_insert(&source.rev);
        ensure!(
            **rev == source.rev,
            "pins.toml pins {} at two revisions",
            source.git
        );
    }

    let mut changes = Vec::new();
    if let Some(table) = table_mut(manifest, DEPENDENCIES, false) {
        for (name, source) in &dependencies {
            if let Some(entry) = table.get_mut(name) {
                pin(
                    entry,
                    source,
                    &format!("workspace.dependencies.{name}"),
                    &mut changes,
                );
            }
        }
        repin(table, &revisions, "workspace.dependencies", &mut changes);
    }

    let wanted: Vec<_> = patches
        .iter()
        .filter(|(name, _)| locked.contains(name))
        .collect();
    let create = !wanted.is_empty();
    if let Some(table) = table_mut(manifest, PATCHES, create) {
        for (name, source) in wanted {
            let what = format!("patch.crates-io.{name}");
            match table.get_mut(name) {
                Some(entry) => pin(entry, source, &what, &mut changes),
                None => {
                    table.insert(name, value(source.inline()));
                    changes.push(format!("{what}: {source}"));
                }
            }
        }
        repin(table, &revisions, "patch.crates-io", &mut changes);
    }

    Ok(changes)
}

/// Where a crate comes from: a git repository, at a revision.
#[derive(Debug, PartialEq, Eq)]
struct Source {
    git: String,
    rev: String,
}

impl Source {
    fn inline(&self) -> InlineTable {
        let mut table = InlineTable::new();
        table.insert("git", self.git.as_str().into());
        table.insert("rev", self.rev.as_str().into());
        table
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.git, short(&self.rev))
    }
}

/// The first digits of a commit, as git shows it.
fn short(rev: &str) -> &str {
    &rev[..rev.len().min(7)]
}

/// The sources of the table `path` of `pins`, by crate, in its order.
fn sources(pins: &DocumentMut, path: [&str; 2]) -> Result<Vec<(String, Source)>> {
    let Some(table) = pins
        .get(path[0])
        .and_then(|item| item.get(path[1]))
        .and_then(Item::as_table_like)
    else {
        return Ok(Vec::new());
    };
    table
        .iter()
        .map(|(name, entry)| {
            let field = |key| entry.get(key).and_then(Item::as_str).map(str::to_owned);
            match (field("git"), field("rev")) {
                (Some(git), Some(rev)) => Ok((name.to_owned(), Source { git, rev })),
                _ => bail!("pins.toml: {name} has no git repository and revision"),
            }
        })
        .collect()
}

/// The table `path` of `manifest`; made if `create`.
fn table_mut<'a>(
    manifest: &'a mut DocumentMut,
    path: [&str; 2],
    create: bool,
) -> Option<&'a mut dyn TableLike> {
    let [outer, inner] = path;
    if create {
        let outer = manifest.entry(outer).or_insert_with(|| {
            let mut table = Table::new();
            table.set_implicit(true);
            Item::Table(table)
        });
        outer
            .as_table_like_mut()?
            .entry(inner)
            .or_insert(Item::Table(Table::new()));
    }
    manifest.get_mut(outer)?.get_mut(inner)?.as_table_like_mut()
}

/// Give `entry`, a dependency (or patch) named `what`, the git repository and revision of
/// `source`, whatever it came from.
fn pin(entry: &mut Item, source: &Source, what: &str, changes: &mut Vec<String>) {
    let was = describe(entry);
    if was.as_ref() == Some(source) {
        return;
    }
    match entry.as_table_like_mut() {
        Some(table) => {
            for key in ["version", "path", "branch", "tag"] {
                table.remove(key);
            }
            table.insert("git", value(source.git.as_str()));
            table.insert("rev", value(source.rev.as_str()));
        }
        // A version requirement
        None => *entry = value(source.inline()),
    }
    match was {
        Some(was) if was.git == source.git => changes.push(format!(
            "{what}: {} → {}",
            short(&was.rev),
            short(&source.rev)
        )),
        _ => changes.push(format!("{what}: {source}")),
    }
}

/// Give every git entry of `table` from a repository of `revisions` that revision.
fn repin(
    table: &mut dyn TableLike,
    revisions: &BTreeMap<&str, &String>,
    prefix: &str,
    changes: &mut Vec<String>,
) {
    for (name, entry) in table.iter_mut() {
        let Some(source) = describe(entry) else {
            continue;
        };
        if let Some(&rev) = revisions.get(source.git.as_str())
            && source.rev != *rev
        {
            let source = Source {
                git: source.git,
                rev: rev.clone(),
            };
            pin(entry, &source, &format!("{prefix}.{}", name.get()), changes);
        }
    }
}

/// The git repository and revision of `entry`, if it is from git with a revision.
fn describe(entry: &Item) -> Option<Source> {
    let field = |key| entry.get(key)?.as_str().map(str::to_owned);
    Some(Source {
        git: field("git")?,
        rev: field("rev").unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PINS: &str = r#"
[workspace.dependencies]
embassy-sync = { git = "https://e", rev = "e2" }
rs-matter-embassy = { git = "https://m", rev = "m2" }

[patch.crates-io]
embassy-net = { git = "https://e", rev = "e2" }
cyw43 = { git = "https://e", rev = "e2" }
esp-hal = { git = "https://h", rev = "h2" }
"#;

    fn sync_str(manifest: &str, locked: &[&str]) -> (String, Vec<String>) {
        let mut manifest: DocumentMut = manifest.parse().unwrap();
        let locked = locked.iter().map(|name| name.to_string()).collect();
        let changes = sync(&PINS.parse().unwrap(), &mut manifest, &locked).unwrap();
        (manifest.to_string(), changes)
    }

    #[test]
    fn pins_what_the_workspace_has() {
        let (manifest, changes) = sync_str(
            r#"[workspace.dependencies]
# Kept
mine = { path = "mine" }
embassy-sync = { git = "https://e", rev = "e1", features = ["defmt"] }
rs-matter-embassy = "0.1"
embassy-usb = { git = "https://e", rev = "e1" }

[patch.crates-io]
embassy-net = { git = "https://e", rev = "e1" }
other = { git = "https://o", rev = "o1" }
"#,
            &["embassy-net", "cyw43", "mine"],
        );
        assert_eq!(
            manifest,
            r#"[workspace.dependencies]
# Kept
mine = { path = "mine" }
embassy-sync = { git = "https://e", rev = "e2", features = ["defmt"] }
rs-matter-embassy = { git = "https://m", rev = "m2" }
embassy-usb = { git = "https://e", rev = "e2" }

[patch.crates-io]
embassy-net = { git = "https://e", rev = "e2" }
other = { git = "https://o", rev = "o1" }
cyw43 = { git = "https://e", rev = "e2" }
"#
        );
        assert_eq!(
            changes,
            [
                "workspace.dependencies.embassy-sync: e1 → e2",
                "workspace.dependencies.rs-matter-embassy: https://m m2",
                "workspace.dependencies.embassy-usb: e1 → e2",
                "patch.crates-io.embassy-net: e1 → e2",
                "patch.crates-io.cyw43: https://e e2",
            ]
        );
    }

    #[test]
    fn adds_the_patch_table() {
        let (manifest, changes) = sync_str("[workspace]\n", &["esp-hal"]);
        assert_eq!(
            manifest,
            "[workspace]\n\n[patch.crates-io]\nesp-hal = { git = \"https://h\", rev = \"h2\" }\n"
        );
        assert_eq!(changes, ["patch.crates-io.esp-hal: https://h h2"]);
    }

    #[test]
    fn pinned_already() {
        let manifest = "[patch.crates-io]\nesp-hal = { git = \"https://h\", rev = \"h2\" }\n";
        assert_eq!(sync_str(manifest, &["esp-hal"]), (manifest.into(), vec![]));
    }

    #[test]
    fn one_revision_per_repository() {
        let pins = "[patch.crates-io]\na = { git = \"https://e\", rev = \"1\" }\n\
                    b = { git = \"https://e\", rev = \"2\" }\n";
        let mut manifest = DocumentMut::new();
        assert!(sync(&pins.parse().unwrap(), &mut manifest, &BTreeSet::new()).is_err());
    }

    /// This repository's own workspace has its pins.
    #[test]
    fn upkeep_has_its_pins() {
        let pins = include_str!("../../pins.toml").parse().unwrap();
        let mut manifest = include_str!("../../Cargo.toml").parse().unwrap();
        let locked = locked(include_str!("../../Cargo.lock")).unwrap();
        assert_eq!(
            sync(&pins, &mut manifest, &locked).unwrap(),
            Vec::<String>::new()
        );
    }
}
