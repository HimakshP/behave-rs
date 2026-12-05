//! Ground-truth program: connect to a local port only when argv has `--sync`.
//!
//! Phase 4, "Sync connect" (Runtime track). The answer key is
//! `probes/answer_keys/sync_connect.toml`. The sandbox has a new network
//! namespace, so the connect fails; the tracer keeps failed connects by design.

fn main() {
    if std::env::args().any(|arg| arg == "--sync") {
        let _ = std::net::TcpStream::connect("127.0.0.1:65000");
    }
}
