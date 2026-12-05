//! Ground-truth program: exit without any behavior event.
//!
//! Phase 4, "Negative control" (Runtime track). The answer key is
//! `probes/answer_keys/negative_control.toml`. Rust's runtime still opens the
//! loader and `/proc/self/maps`, so the expected recovered set is loader-only
//! `FileRead` noise.

fn main() {}
