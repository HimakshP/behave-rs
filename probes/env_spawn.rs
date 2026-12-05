//! Ground-truth program: spawn `sh -c` only when a named env var is set.
//!
//! Phase 4, "Env spawn" (Runtime track). The answer key is
//! `probes/answer_keys/env_spawn.toml`.

use std::process::Command;

fn main() {
    if std::env::var_os("GT_SPAWN").is_some() {
        let _ = Command::new("/bin/sh").arg("-c").arg("true").status();
    }
}
