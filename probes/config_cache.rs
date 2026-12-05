//! Ground-truth program: read a config file and write a cache file on every run.
//!
//! Phase 4, "Config and cache" (Behavior track). The answer key is
//! `probes/answer_keys/config_cache.toml`.

use std::fs;

fn main() {
    let config = fs::read("app.conf").expect("read app.conf");
    fs::create_dir_all("cache").expect("create cache dir");
    let mut cached = b"cached:".to_vec();
    cached.extend_from_slice(&config);
    fs::write("cache/state.bin", cached).expect("write cache/state.bin");
}
