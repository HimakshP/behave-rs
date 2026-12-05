//! Ground-truth program: create a file under `~/.cache`, then delete it.
//!
//! Phase 4, "Cache drop" (Behavior track). The answer key is
//! `probes/answer_keys/cache_drop.toml`. The scorer sets `HOME=.` so `~`
//! resolves inside the sandbox working directory.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let cache_dir = home.join(".cache");
    fs::create_dir_all(&cache_dir).expect("create ~/.cache");
    let state = cache_dir.join("gt-state.tmp");
    fs::write(&state, b"temporary state").expect("write cache file");
    fs::remove_file(&state).expect("remove cache file");
}
