//! CLI for `behave ./target-binary --inputs inputs.toml`.
//!
//! `--out-dir` and `--dot` are scaffold flags. The brief requires JSON and
//! Markdown always, and a Graphviz DOT file only as an optional output. It
//! does not name those two flags.

use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "behave",
    version,
    about = "Trace a Linux binary under several inputs and report invariant vs conditional behavior."
)]
pub struct Cli {
    /// Path to the target binary. Only a benign program you wrote, or a standard utility.
    pub binary: PathBuf,

    /// TOML file of input cases (argv, env, stdin, config files).
    #[arg(long)]
    pub inputs: PathBuf,

    /// Directory for the JSON report, Markdown report, and optional DOT file.
    #[arg(long, default_value = "out")]
    pub out_dir: PathBuf,

    /// Also write a Graphviz DOT file of the event graph.
    #[arg(long)]
    pub dot: bool,

    /// Per-case timeout in seconds. 0 disables the timeout.
    #[arg(long, default_value_t = 60)]
    pub timeout: u64,
}
