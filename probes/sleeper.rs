//! Probe: sleep until killed.
//!
//! Regression fixture for the per-case timeout: without a deadline this target
//! keeps `behave` alive indefinitely.

fn main() {
    std::thread::sleep(std::time::Duration::from_secs(600));
}
