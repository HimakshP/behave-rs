//! Behavioral RE tool described in `Behavioral RE Tool: Minimal Project Scope`.
//!
//! Phase 1 locks the trace shape, syscall map, normalization, successive event
//! graph, and invariant/conditional classification. Phase 2 adds profile
//! building, report writing, and `trace_case`. `run` traces each input case,
//! diffs them once, and writes the report.

mod cli;
mod diff;
mod events;
mod inputs;
mod model;
mod report;
mod sandbox;
mod trace_run;
mod tracer;

pub use cli::Cli;
pub use diff::{CaseBehavior, Finding, InputDifference, case_behavior, classify};
pub use events::{Endpoint, Event, NormalizedRun, normalize};
pub use inputs::{InputCase, InputFile, Inputs};
pub use model::{Capability, EventEdge, EventGraph, Profile, profile_from_trace};
pub use report::{Report, ReportPaths, RunProfile, report_paths, write_report};
pub use sandbox::{SandboxBackend, SandboxPlan, select_backend};
pub use trace_run::{DEFAULT_TIMEOUT, trace_case, trace_case_with_timeout};
pub use tracer::{
    AT_FDCWD, CLONE_FILES, RawSyscall, SyscallDetail, SyscallKind, Trace, format_ipv4, format_ipv6,
    format_unix, shares_files, syscall_kind,
};

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};

/// One invocation of `behave`.
#[derive(Debug, Clone)]
pub struct RunRequest {
    pub binary: PathBuf,
    pub inputs: PathBuf,
    pub out_dir: PathBuf,
    pub dot: bool,
    pub timeout: Duration,
}

impl From<Cli> for RunRequest {
    fn from(cli: Cli) -> Self {
        Self {
            binary: cli.binary,
            inputs: cli.inputs,
            out_dir: cli.out_dir,
            dot: cli.dot,
            timeout: Duration::from_secs(cli.timeout),
        }
    }
}

/// Trace every input case, diff the runs once, and write the report.
///
/// A failed case returns before any report file is written.
pub fn run(request: RunRequest) -> Result<Report> {
    if !request.binary.is_file() {
        bail!("target is not a file: {}", request.binary.display());
    }
    let inputs = inputs::load(&request.inputs)
        .with_context(|| format!("load inputs {}", request.inputs.display()))?;

    let mut runs = Vec::with_capacity(inputs.case.len());
    let mut behaviors = Vec::with_capacity(inputs.case.len());
    for case in &inputs.case {
        let trace = trace_case_with_timeout(&request.binary, case, request.timeout)
            .with_context(|| format!("trace case {}", case.name))?;
        runs.push(report::RunProfile {
            case_name: case.name.clone(),
            profile: profile_from_trace(&trace),
        });
        behaviors.push(case_behavior(case, &trace));
    }

    let report = Report {
        target: request.binary,
        runs,
        findings: classify(&behaviors),
    };
    write_report(&report, &request.out_dir, request.dot)?;
    Ok(report)
}
