use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use behavioral_re::{Event, Finding, Report, RunRequest, run};

fn out_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("behavioral-re-{label}-{nanos}"))
}

fn write_inputs(dir: &Path, body: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join("inputs.toml");
    std::fs::write(&path, body).unwrap();
    path
}

fn read_report(dir: &Path) -> Report {
    let json = std::fs::read_to_string(dir.join("report.json")).unwrap();
    serde_json::from_str(&json).unwrap()
}

fn invariant(finding: &Finding, pred: impl FnOnce(&Event) -> bool) -> bool {
    match finding {
        Finding::Invariant { behavior } => pred(behavior),
        Finding::Conditional { .. } => false,
    }
}

#[test]
fn file_rw_findings_are_invariant() {
    let dir = out_dir("file");
    let inputs = write_inputs(
        &dir,
        r#"
[[case]]
name = "file"

[[case.files]]
path = "in.txt"
contents = "hi"
"#,
    );
    let report = run(RunRequest {
        binary: PathBuf::from(env!("CARGO_BIN_EXE_file_rw")),
        inputs,
        out_dir: dir.join("out"),
        dot: false,
        timeout: Duration::from_secs(60),
    })
    .unwrap();
    let read = PathBuf::from("in.txt");
    let wrote = PathBuf::from("out.txt");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| invariant(finding, |event| {
                matches!(event, Event::FileRead { path } if path == &read)
            }))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| invariant(finding, |event| {
                matches!(event, Event::FileWrite { path } if path == &wrote)
            }))
    );
    let on_disk = read_report(&dir.join("out"));
    assert_eq!(on_disk.findings, report.findings);
    assert!(dir.join("out/report.json").is_file());
    assert!(dir.join("out/report.md").is_file());
    assert!(!dir.join("out/graph.dot").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn connect_sync_is_conditional_in_the_report() {
    let dir = out_dir("connect");
    let inputs = write_inputs(
        &dir,
        r#"
[[case]]
name = "baseline"

[[case]]
name = "sync"
argv = ["--sync"]
"#,
    );
    let report = run(RunRequest {
        binary: PathBuf::from(env!("CARGO_BIN_EXE_connect_sync")),
        inputs,
        out_dir: dir.join("out"),
        dot: false,
        timeout: Duration::from_secs(60),
    })
    .unwrap();
    let connect = report.findings.iter().find(|finding| {
        matches!(
            finding,
            Finding::Conditional { behavior: Event::NetConnect { addr }, .. }
                if addr == "10.0.0.5:8080"
        )
    });
    let Finding::Conditional { trigger, .. } = connect.expect("conditional connect") else {
        unreachable!()
    };
    assert_eq!(trigger.present_in, vec!["sync".to_string()]);
    assert_eq!(trigger.absent_from, vec!["baseline".to_string()]);
    assert_eq!(trigger.note, "argv=[\"--sync\"]");
    let markdown = std::fs::read_to_string(dir.join("out/report.md")).unwrap();
    assert!(markdown.contains("only when argv=[\"--sync\"]: NetConnect 10.0.0.5:8080"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fork_exec_writes_a_dot_edge() {
    let dir = out_dir("fork");
    let inputs = write_inputs(
        &dir,
        r#"
[[case]]
name = "run"
"#,
    );
    let report = run(RunRequest {
        binary: PathBuf::from(env!("CARGO_BIN_EXE_fork_exec")),
        inputs,
        out_dir: dir.join("out"),
        dot: true,
        timeout: Duration::from_secs(60),
    })
    .unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|finding| invariant(finding, |event| matches!(event, Event::Spawn)))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| invariant(finding, |event| {
                matches!(event, Event::Exec { path, .. } if path.ends_with("sh"))
            }))
    );
    let dot = std::fs::read_to_string(dir.join("out/graph.dot")).unwrap();
    assert!(dot.contains("->"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn behave_writes_the_file_read() {
    let dir = out_dir("cli");
    let inputs = write_inputs(
        &dir,
        r#"
[[case]]
name = "file"

[[case.files]]
path = "in.txt"
contents = "hi"
"#,
    );
    let out = dir.join("out");
    let status = Command::new(env!("CARGO_BIN_EXE_behave"))
        .arg(env!("CARGO_BIN_EXE_file_rw"))
        .arg("--inputs")
        .arg(&inputs)
        .arg("--out-dir")
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success());
    let markdown = std::fs::read_to_string(out.join("report.md")).unwrap();
    assert!(markdown.contains("FileRead in.txt"));
    let _ = std::fs::remove_dir_all(&dir);
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths).find_map(|dir| {
        let candidate = dir.join(name);
        candidate.is_file().then_some(candidate)
    })
}

#[test]
fn behave_falls_back_to_unshare_when_bwrap_cannot_sandbox() {
    use std::os::unix::fs::PermissionsExt;

    let Some(unshare) = find_on_path("unshare") else {
        return; // no fallback backend on this host
    };
    let dir = out_dir("fallback");
    let fakebin = dir.join("bin");
    std::fs::create_dir_all(&fakebin).unwrap();
    let bwrap = fakebin.join("bwrap");
    std::fs::write(
        &bwrap,
        "#!/bin/sh\n[ \"$1\" = \"--version\" ] && exit 0\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&bwrap, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&unshare, fakebin.join("unshare")).unwrap();

    let inputs = write_inputs(
        &dir,
        r#"
[[case]]
name = "file"

[[case.files]]
path = "in.txt"
contents = "hi"
"#,
    );
    let out = dir.join("out");
    let status = Command::new(env!("CARGO_BIN_EXE_behave"))
        .env("PATH", &fakebin)
        .arg(env!("CARGO_BIN_EXE_file_rw"))
        .arg("--inputs")
        .arg(&inputs)
        .arg("--out-dir")
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success());
    let markdown = std::fs::read_to_string(out.join("report.md")).unwrap();
    assert!(markdown.contains("FileRead in.txt"), "report: {markdown}");
    let _ = std::fs::remove_dir_all(&dir);
}
