//! Ground-truth program: write a file, then rename it.
//!
//! Phase 4, "Rename or mkdir" (Behavior track). The answer key is
//! `probes/answer_keys/rename_file.toml`. The vocabulary has no rename event,
//! so the map expands it to `FileDelete` of the old path and `FileWrite` of
//! the new path.

use std::fs;

fn main() {
    fs::write("old.txt", b"payload").expect("write old.txt");
    fs::rename("old.txt", "new.txt").expect("rename old.txt to new.txt");
}
