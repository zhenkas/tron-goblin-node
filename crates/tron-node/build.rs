//! Embeds the git short-SHA (with a `-dirty` marker for an uncommitted tree)
//! into the binary as `GOBLIN_GIT_SHA`, surfaced on the startup `🧌 build:` line.
//! Falls back to `unknown` outside a git checkout (e.g. a packaged source tree).
//!
//! The script reruns only when something it reports may have moved: the
//! checkout's HEAD, its branch (loose or packed), its index, or a source
//! file of the node's crates. Every watched path exists — cargo reruns a
//! script with a missing watched path on every build, and with it this
//! whole crate. Neither `target` nor the whole `.git` is watched.

use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    // `--no-optional-locks`: reading the status must not rewrite the index
    // (which is watched, and would make the next build rerun this script).
    let out = Command::new("git")
        .arg("--no-optional-locks")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// `(git dir, common dir)` of the checkout holding `start`, found without
/// running git: the first `.git` walking up — a directory, or a worktree's
/// `.git` file naming its git dir (`gitdir: …`), whose `commondir` names
/// where the refs live.
fn git_dirs(start: &Path) -> Option<(PathBuf, PathBuf)> {
    let dot = start.ancestors().map(|d| d.join(".git")).find(|g| g.exists())?;
    let git_dir = if dot.is_dir() {
        dot
    } else {
        let text = std::fs::read_to_string(&dot).ok()?;
        let named = PathBuf::from(text.trim().strip_prefix("gitdir:")?.trim());
        dot.parent()?.join(named)
    };
    let common = match std::fs::read_to_string(git_dir.join("commondir")) {
        Ok(text) => git_dir.join(text.trim()),
        Err(_) => git_dir.clone(),
    };
    Some((git_dir, common))
}

fn watch(path: &Path) {
    if path.exists() {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let mut sha = git(&manifest, &["rev-parse", "--short=9", "HEAD"]).unwrap_or_else(|| "unknown".to_string());
    // Mark a build from an uncommitted working tree so a quick local build is
    // never mistaken for the committed revision during divergence triage.
    if git(&manifest, &["status", "--porcelain"]).map(|s| !s.is_empty()).unwrap_or(false) {
        sha.push_str("-dirty");
    }
    println!("cargo:rustc-env=GOBLIN_GIT_SHA={sha}");

    println!("cargo:rerun-if-changed=build.rs");
    // Sources: the node's crates (this crate's siblings under `crates/`) and
    // the workspace manifest and lock beside them; an edit there may make
    // the tree dirty or clean again without HEAD or the index moving.
    // Known limit: the status covers the whole repository, but only these
    // paths are watched — an edit elsewhere that leaves the index alone may
    // not refresh the -dirty mark until the next rerun.
    let crates = manifest.parent().filter(|p| p.ends_with("crates")).unwrap_or(&manifest);
    watch(crates);
    if let Some(workspace) = crates.parent().filter(|_| crates != manifest.as_path()) {
        watch(&workspace.join("Cargo.toml"));
        watch(&workspace.join("Cargo.lock"));
    }
    if let Some((git_dir, common)) = git_dirs(&manifest) {
        let head = git_dir.join("HEAD");
        watch(&head);
        watch(&git_dir.join("index"));
        // A commit moves the branch, not HEAD: its loose ref (watched by
        // its directory, so a ref written after a pack is seen) and the
        // packed refs. A pack removes the loose ref and, for a branch
        // named with `/` (review/nested), its now empty directory: then
        // the nearest existing ancestor up to refs/heads is watched, so
        // the ref written there again (a commit, reset --soft,
        // update-ref) is still seen. Never above refs/heads.
        if let Ok(text) = std::fs::read_to_string(&head) {
            if let Some(branch) = text.trim().strip_prefix("ref: ") {
                let heads = common.join("refs").join("heads");
                if let Some(dir) = common.join(branch).parent() {
                    if let Some(found) = dir.ancestors().take_while(|d| d.starts_with(&heads)).find(|d| d.is_dir()) {
                        watch(found);
                    }
                }
            }
        }
        watch(&common.join("packed-refs"));
    }
}
