//! Probe: read all of stdin, and write `stdin_ok` only when the byte count
//! matches `argv[1]`.
//!
//! Regression fixture for the large-stdin deadlock: the marker appears only
//! when the entire payload was delivered.

use std::fs;
use std::io::{self, Read};

fn main() {
    let expected = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse::<usize>().ok())
        .unwrap_or(0);
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).expect("read stdin");
    if data.len() == expected {
        fs::write("stdin_ok", b"ok").expect("write stdin_ok");
    }
}
