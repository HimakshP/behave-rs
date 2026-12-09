//! Run one input case under an external `bwrap` or `unshare` wrapper and record
//! a [`Trace`] with ptrace.
//!
//! The launch `execve` of the target is not stored. Recording starts at that
//! exec, then includes descendants. `connect` is kept even when it fails.

use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::CString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use nix::errno::Errno;
use nix::sys::ptrace::{self, Options};
use nix::sys::signal::Signal;
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, execve, fork};

use crate::inputs::InputCase;
use crate::sandbox::{SandboxBackend, select_backend};
use crate::tracer::{
    AT_FDCWD, RawSyscall, SyscallDetail, SyscallKind, Trace, format_ipv4, format_ipv6, format_unix,
    shares_files, syscall_kind,
};

const MAX_STOPS: u32 = 100_000;
const MAX_PATH: usize = 4096;
const MAX_ARGV: usize = 256;
const O_CLOEXEC: i32 = 0o2_000_000;
const F_DUPFD: u64 = 0;
const F_DUPFD_CLOEXEC: u64 = 1030;
const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

const OPTIONS: Options = Options::PTRACE_O_TRACESYSGOOD
    .union(Options::PTRACE_O_TRACEFORK)
    .union(Options::PTRACE_O_TRACEVFORK)
    .union(Options::PTRACE_O_TRACECLONE)
    .union(Options::PTRACE_O_TRACEEXEC)
    .union(Options::PTRACE_O_EXITKILL);

/// Default per-case timeout. Zero disables it.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

pub fn trace_case(binary: &Path, case: &InputCase) -> Result<Trace> {
    trace_case_with_timeout(binary, case, DEFAULT_TIMEOUT)
}

pub fn trace_case_with_timeout(
    binary: &Path,
    case: &InputCase,
    timeout: Duration,
) -> Result<Trace> {
    let binary = binary
        .canonicalize()
        .with_context(|| format!("target {}", binary.display()))?;
    let backend = select_backend(bwrap_works());
    let work = temp_dir()?;
    let _cleanup = Cleanup(work.clone());
    for file in &case.files {
        plant(&work, file.path.as_str(), file.contents.as_bytes())?;
    }
    let (root, syscalls) = spawn_and_trace(&binary, case, &work, backend, timeout)?;
    Ok(Trace {
        root_pid: root,
        syscalls,
    })
}

fn bwrap_works() -> bool {
    static BWRAP_WORKS: OnceLock<bool> = OnceLock::new();
    *BWRAP_WORKS.get_or_init(|| {
        Command::new("bwrap")
            .args([
                "--unshare-net",
                "--die-with-parent",
                "--ro-bind",
                "/",
                "/",
                "--",
                "/bin/true",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    })
}

fn temp_dir() -> Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let path = env::temp_dir().join(format!("behavioral-re-{nanos}"));
    fs::create_dir(&path).with_context(|| format!("create {}", path.display()))?;
    Ok(path)
}

fn plant(work: &Path, relative: &str, contents: &[u8]) -> Result<()> {
    if !is_work_relative(relative) {
        bail!("file path must stay inside the working directory: {relative}");
    }
    let dest = work.join(relative);
    if !dest.starts_with(work) {
        bail!("file path must stay inside the working directory: {relative}");
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    fs::write(&dest, contents).with_context(|| format!("write {}", dest.display()))?;
    Ok(())
}

fn is_work_relative(path: &str) -> bool {
    let path_buf = Path::new(path);
    !path.is_empty()
        && !path_buf.is_absolute()
        && path_buf
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn spawn_and_trace(
    binary: &Path,
    case: &InputCase,
    work: &Path,
    backend: SandboxBackend,
    timeout: Duration,
) -> Result<(i32, Vec<RawSyscall>)> {
    let wrapper_name = match backend {
        SandboxBackend::Bwrap => "bwrap",
        SandboxBackend::Unshare => "unshare",
    };
    let wrapper_path =
        find_on_path(wrapper_name).with_context(|| format!("{wrapper_name} is not on PATH"))?;
    let argv = wrapper_argv(backend, work, binary, case);
    let argv = cstrings(&argv)?;
    let env = case
        .env
        .iter()
        .map(|(key, value)| CString::new(format!("{key}={value}")))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("case env contains an interior NUL")?;
    let wrapper = CString::new(wrapper_path.as_os_str().as_bytes()).context("wrapper path")?;

    let (stdin_read, stdin_write, null_fd) = stdin_fds(case)?;

    match unsafe { fork() }.context("fork tracer child")? {
        ForkResult::Child => {
            run_child(
                &wrapper,
                &argv,
                &env,
                work,
                stdin_read,
                stdin_write,
                null_fd,
            );
        }
        ForkResult::Parent { child } => {
            if stdin_read >= 0 {
                unsafe { libc::close(stdin_read) };
            }
            if null_fd >= 0 {
                unsafe { libc::close(null_fd) };
            }
            // Feed stdin from a thread. Writing it inline while the tracee is
            // stopped fills the pipe buffer and blocks before it can resume.
            let writer = case.stdin.clone().map(|text| {
                thread::spawn(move || {
                    let _ = write_fd(stdin_write, text.as_bytes());
                    unsafe { libc::close(stdin_write) };
                })
            });
            let result = follow(child, binary, timeout);
            if let Some(handle) = writer {
                let _ = handle.join();
            }
            Ok((child.as_raw(), result?))
        }
    }
}

fn stdin_fds(case: &InputCase) -> Result<(i32, i32, i32)> {
    if case.stdin.is_some() {
        let mut pipes = [0; 2];
        if unsafe { libc::pipe(pipes.as_mut_ptr()) } != 0 {
            bail!("pipe stdin: {}", std::io::Error::last_os_error());
        }
        Ok((pipes[0], pipes[1], -1))
    } else {
        let null = CString::new("/dev/null").unwrap();
        let fd = unsafe { libc::open(null.as_ptr(), libc::O_RDONLY) };
        if fd < 0 {
            bail!("open /dev/null: {}", std::io::Error::last_os_error());
        }
        Ok((-1, -1, fd))
    }
}

fn run_child(
    wrapper: &CString,
    argv: &[CString],
    env: &[CString],
    work: &Path,
    stdin_read: i32,
    stdin_write: i32,
    null_fd: i32,
) -> ! {
    let _ = ptrace::traceme();
    unsafe { libc::raise(libc::SIGSTOP) };
    let _ = env::set_current_dir(work);
    unsafe {
        if stdin_write >= 0 {
            libc::close(stdin_write);
        }
        if stdin_read >= 0 {
            libc::dup2(stdin_read, 0);
            if stdin_read != 0 {
                libc::close(stdin_read);
            }
        } else if null_fd >= 0 {
            libc::dup2(null_fd, 0);
            if null_fd != 0 {
                libc::close(null_fd);
            }
        }
    }
    let _ = execve(wrapper, argv, env);
    unsafe { libc::_exit(127) }
}

fn follow(root: Pid, target: &Path, timeout: Duration) -> Result<Vec<RawSyscall>> {
    let mut alive = HashSet::from([root.as_raw()]);
    let mut recording = HashSet::new();
    let mut expecting_exit: HashMap<i32, bool> = HashMap::new();
    let mut pending_exec: HashMap<i32, RawSyscall> = HashMap::new();
    let mut syscalls = Vec::new();
    let mut steps = 0u32;
    let deadline = (!timeout.is_zero()).then(|| Instant::now() + timeout);
    let mut timed_out = false;
    let mut grace_deadline = None::<Instant>;

    loop {
        if alive.is_empty() {
            break;
        }
        let now = Instant::now();
        if grace_deadline.is_some_and(|limit| now >= limit) {
            break;
        }
        if grace_deadline.is_none() && deadline.is_some_and(|limit| now >= limit) {
            timed_out = true;
            grace_deadline = Some(now + Duration::from_secs(2));
            kill_tracees(&alive);
        }
        let Some(status) = wait_traced(&alive)? else {
            break;
        };
        if matches!(&status, WaitStatus::StillAlive) {
            continue;
        }
        steps += 1;
        if steps > MAX_STOPS {
            bail!("trace exceeded {MAX_STOPS} stops");
        }
        match status {
            WaitStatus::Exited(pid, _) | WaitStatus::Signaled(pid, _, _) => {
                let id = pid.as_raw();
                alive.remove(&id);
                expecting_exit.remove(&id);
                recording.remove(&id);
            }
            WaitStatus::PtraceEvent(pid, _, event) => {
                on_event(pid, event, &mut alive, &mut recording, &mut expecting_exit);
                resume(pid, None)?;
            }
            WaitStatus::PtraceSyscall(pid) => {
                on_syscall(
                    pid,
                    target,
                    &mut expecting_exit,
                    &mut pending_exec,
                    &mut recording,
                    &mut syscalls,
                )?;
                resume(pid, None)?;
            }
            WaitStatus::Stopped(pid, sig) => {
                alive.insert(pid.as_raw());
                let _ = ptrace::setoptions(pid, OPTIONS);
                let deliver = if sig == Signal::SIGSTOP || sig == Signal::SIGTRAP {
                    None
                } else {
                    Some(sig)
                };
                resume(pid, deliver)?;
            }
            _ => {}
        }
    }
    if timed_out {
        bail!("trace timed out after {}s", timeout.as_secs());
    }
    Ok(syscalls)
}

/// SIGKILL every tracee still alive after the deadline.
fn kill_tracees(alive: &HashSet<i32>) {
    for pid in alive {
        unsafe { libc::kill(*pid, libc::SIGKILL) };
    }
}

/// Wait for a stop or exit of a pid this trace owns.
///
/// `waitpid(-1)` also reaps children of other threads in this process, so
/// parallel `cargo test` runs steal each other's tracees and the traces come
/// back empty.
fn wait_traced(alive: &HashSet<i32>) -> Result<Option<WaitStatus>> {
    if alive.is_empty() {
        return Ok(None);
    }
    let poll_deadline = Instant::now() + Duration::from_millis(20);
    loop {
        let mut running = false;
        for id in alive.iter().copied().collect::<Vec<_>>() {
            match waitpid(Pid::from_raw(id), Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) => running = true,
                Ok(status) => return Ok(Some(status)),
                Err(Errno::ECHILD) => {}
                Err(Errno::EINTR) => running = true,
                Err(err) => return Err(err.into()),
            }
        }
        if !running {
            return Ok(None);
        }
        // Return to the caller periodically so it can enforce the deadline.
        if Instant::now() >= poll_deadline {
            return Ok(Some(WaitStatus::StillAlive));
        }
        thread::sleep(Duration::from_micros(200));
    }
}

fn on_event(
    pid: Pid,
    event: i32,
    alive: &mut HashSet<i32>,
    recording: &mut HashSet<i32>,
    expecting_exit: &mut HashMap<i32, bool>,
) {
    // Syscall-exit for execve still arrives after this event. Clearing the
    // phase bit here would treat that exit as a new entry and drop `Exec`.
    let _ = expecting_exit;
    if event == libc::PTRACE_EVENT_FORK
        || event == libc::PTRACE_EVENT_VFORK
        || event == libc::PTRACE_EVENT_CLONE
    {
        if let Ok(message) = ptrace::getevent(pid) {
            let child = message as i32;
            alive.insert(child);
            if recording.contains(&pid.as_raw()) {
                recording.insert(child);
            }
            let _ = resume(Pid::from_raw(child), None);
        }
    }
}

fn on_syscall(
    pid: Pid,
    target: &Path,
    expecting_exit: &mut HashMap<i32, bool>,
    pending_exec: &mut HashMap<i32, RawSyscall>,
    recording: &mut HashSet<i32>,
    syscalls: &mut Vec<RawSyscall>,
) -> Result<()> {
    let id = pid.as_raw();
    let regs = Regs::from_libc(ptrace::getregs(pid)?);
    // execve pointers die with the old address space, so read them on entry.
    if !expecting_exit.get(&id).copied().unwrap_or(false) {
        expecting_exit.insert(id, true);
        if syscall_kind(regs.orig_rax) == Some(SyscallKind::Execve) {
            if let Some(detail) = decode_detail(SyscallKind::Execve, &regs, 0, &PidMem(pid)) {
                pending_exec.insert(
                    id,
                    RawSyscall {
                        pid: id,
                        number: regs.orig_rax,
                        kind: SyscallKind::Execve,
                        detail,
                    },
                );
            }
        }
        return Ok(());
    }
    expecting_exit.insert(id, false);
    if let Some(call) = pending_exec.remove(&id) {
        if (regs.rax as i64) >= 0 && regs.orig_rax == call.number {
            keep(call, target, recording, syscalls);
        }
        return Ok(());
    }
    let Some(call) = decode_exit(id, &regs, &PidMem(pid)) else {
        return Ok(());
    };
    keep(call, target, recording, syscalls);
    Ok(())
}

fn keep(
    call: RawSyscall,
    target: &Path,
    recording: &mut HashSet<i32>,
    syscalls: &mut Vec<RawSyscall>,
) {
    if let SyscallDetail::Execve { path, .. } = &call.detail {
        if path == target && recording.insert(call.pid) {
            return;
        }
    }
    if !recording.contains(&call.pid) {
        return;
    }
    if let Some(child) = spawned_child(&call.detail) {
        recording.insert(child);
    }
    syscalls.push(call);
}

fn spawned_child(detail: &SyscallDetail) -> Option<i32> {
    match detail {
        SyscallDetail::Fork { child } | SyscallDetail::Clone { child, .. } => Some(*child),
        _ => None,
    }
}

fn resume(pid: Pid, signal: Option<Signal>) -> Result<()> {
    ptrace::syscall(pid, signal).with_context(|| format!("resume {pid}"))?;
    Ok(())
}

fn write_fd(fd: i32, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            bail!("write stdin: {err}");
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

fn wrapper_argv(
    backend: SandboxBackend,
    work: &Path,
    binary: &Path,
    case: &InputCase,
) -> Vec<String> {
    let work = work.display().to_string();
    let binary = binary.display().to_string();
    let mut argv = match backend {
        SandboxBackend::Bwrap => vec![
            "bwrap".to_string(),
            "--unshare-net".to_string(),
            "--die-with-parent".to_string(),
            "--ro-bind".to_string(),
            "/".to_string(),
            "/".to_string(),
            "--bind".to_string(),
            work.clone(),
            work.clone(),
            "--chdir".to_string(),
            work,
            "--".to_string(),
            binary,
        ],
        SandboxBackend::Unshare => vec![
            "unshare".to_string(),
            "--user".to_string(),
            "--map-root-user".to_string(),
            "--net".to_string(),
            "--fork".to_string(),
            "--".to_string(),
            binary,
        ],
    };
    argv.extend(case.argv.iter().cloned());
    argv
}

fn cstrings(args: &[String]) -> Result<Vec<CString>> {
    args.iter()
        .map(|arg| CString::new(arg.as_str()).map_err(anyhow::Error::from))
        .collect::<Result<Vec<_>>>()
        .context("wrapper argument contains an interior NUL")
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let paths = env::var_os("PATH")?;
    env::split_paths(&paths).find_map(|dir| {
        let candidate = dir.join(name);
        candidate.is_file().then_some(candidate)
    })
}

#[allow(dead_code)]
struct Regs {
    orig_rax: u64,
    rax: u64,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    r10: u64,
    r8: u64,
    r9: u64,
}

impl Regs {
    fn from_libc(regs: libc::user_regs_struct) -> Self {
        Self {
            orig_rax: regs.orig_rax,
            rax: regs.rax,
            rdi: regs.rdi,
            rsi: regs.rsi,
            rdx: regs.rdx,
            r10: regs.r10,
            r8: regs.r8,
            r9: regs.r9,
        }
    }
}

trait TraceMem {
    fn read_exact_at(&self, addr: u64, buf: &mut [u8]) -> bool;
}

struct PidMem(Pid);

impl TraceMem for PidMem {
    fn read_exact_at(&self, addr: u64, buf: &mut [u8]) -> bool {
        if addr == 0 || buf.is_empty() {
            return false;
        }
        let local = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let remote = libc::iovec {
            iov_base: addr as usize as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let read = unsafe { libc::process_vm_readv(self.0.as_raw(), &local, 1, &remote, 1, 0) };
        read == buf.len() as isize
    }
}

#[cfg(test)]
struct MapMem {
    base: u64,
    data: Vec<u8>,
}

#[cfg(test)]
impl TraceMem for MapMem {
    fn read_exact_at(&self, addr: u64, buf: &mut [u8]) -> bool {
        let Some(start) = addr.checked_sub(self.base) else {
            return false;
        };
        let start = start as usize;
        let end = start.saturating_add(buf.len());
        if end > self.data.len() {
            return false;
        }
        buf.copy_from_slice(&self.data[start..end]);
        true
    }
}

#[cfg(test)]
struct EmptyMem;

#[cfg(test)]
impl TraceMem for EmptyMem {
    fn read_exact_at(&self, _addr: u64, _buf: &mut [u8]) -> bool {
        false
    }
}

fn decode_exit(pid: i32, regs: &Regs, mem: &dyn TraceMem) -> Option<RawSyscall> {
    let kind = syscall_kind(regs.orig_rax)?;
    let ret = regs.rax as i64;
    if ret < 0 && kind != SyscallKind::Connect {
        return None;
    }
    if ret == 0 && matches!(kind, SyscallKind::Fork | SyscallKind::Clone) {
        return None;
    }
    let detail = decode_detail(kind, regs, ret, mem)?;
    Some(RawSyscall {
        pid,
        number: regs.orig_rax,
        kind,
        detail,
    })
}

fn decode_detail(
    kind: SyscallKind,
    regs: &Regs,
    ret: i64,
    mem: &dyn TraceMem,
) -> Option<SyscallDetail> {
    let newfd = ret as i32;
    Some(match kind {
        SyscallKind::Openat if regs.orig_rax == 2 => SyscallDetail::Openat {
            dirfd: AT_FDCWD,
            path: read_path(mem, regs.rdi)?,
            flags: regs.rsi as i32,
            newfd,
        },
        SyscallKind::Openat => SyscallDetail::Openat {
            dirfd: regs.rdi as i32,
            path: read_path(mem, regs.rsi)?,
            flags: regs.rdx as i32,
            newfd,
        },
        SyscallKind::Read => SyscallDetail::Read {
            fd: regs.rdi as i32,
        },
        SyscallKind::Write => SyscallDetail::Write {
            fd: regs.rdi as i32,
        },
        SyscallKind::Close => SyscallDetail::Close {
            fd: regs.rdi as i32,
        },
        SyscallKind::Dup => SyscallDetail::Dup {
            oldfd: regs.rdi as i32,
            newfd,
        },
        SyscallKind::Dup2 => SyscallDetail::Dup2 {
            oldfd: regs.rdi as i32,
            newfd: regs.rsi as i32,
        },
        SyscallKind::Dup3 => SyscallDetail::Dup3 {
            oldfd: regs.rdi as i32,
            newfd: regs.rsi as i32,
            cloexec: regs.rdx as i32 & O_CLOEXEC != 0,
        },
        SyscallKind::Socket => SyscallDetail::Socket { newfd },
        SyscallKind::Connect => SyscallDetail::Connect {
            fd: regs.rdi as i32,
            addr: read_sockaddr(mem, regs.rsi, regs.rdx)?,
        },
        SyscallKind::Execve if regs.orig_rax == 322 => SyscallDetail::Execve {
            dirfd: regs.rdi as i32,
            path: read_path(mem, regs.rsi)?,
            argv: read_argv(mem, regs.rdx),
        },
        SyscallKind::Execve => SyscallDetail::Execve {
            dirfd: AT_FDCWD,
            path: read_path(mem, regs.rdi)?,
            argv: read_argv(mem, regs.rsi),
        },
        SyscallKind::Clone if regs.orig_rax == 435 => SyscallDetail::Clone {
            child: newfd,
            shares_files: shares_files(read_u64(mem, regs.rdi)?),
        },
        SyscallKind::Clone => SyscallDetail::Clone {
            child: newfd,
            shares_files: shares_files(regs.rdi),
        },
        SyscallKind::Fork => SyscallDetail::Fork { child: newfd },
        SyscallKind::Unlink if regs.orig_rax == 263 => SyscallDetail::Unlink {
            dirfd: regs.rdi as i32,
            path: read_path(mem, regs.rsi)?,
        },
        SyscallKind::Unlink => SyscallDetail::Unlink {
            dirfd: AT_FDCWD,
            path: read_path(mem, regs.rdi)?,
        },
        SyscallKind::Mkdir if regs.orig_rax == 258 => SyscallDetail::Mkdir {
            dirfd: regs.rdi as i32,
            path: read_path(mem, regs.rsi)?,
        },
        SyscallKind::Mkdir => SyscallDetail::Mkdir {
            dirfd: AT_FDCWD,
            path: read_path(mem, regs.rdi)?,
        },
        SyscallKind::Chmod if regs.orig_rax == 268 || regs.orig_rax == 452 => {
            SyscallDetail::Chmod {
                dirfd: regs.rdi as i32,
                path: read_path(mem, regs.rsi)?,
            }
        }
        SyscallKind::Chmod => SyscallDetail::Chmod {
            dirfd: AT_FDCWD,
            path: read_path(mem, regs.rdi)?,
        },
        SyscallKind::Rename if regs.orig_rax == 264 || regs.orig_rax == 316 => {
            SyscallDetail::Rename {
                from_dirfd: regs.rdi as i32,
                from: read_path(mem, regs.rsi)?,
                to_dirfd: regs.rdx as i32,
                to: read_path(mem, regs.r10)?,
            }
        }
        SyscallKind::Rename => SyscallDetail::Rename {
            from_dirfd: AT_FDCWD,
            from: read_path(mem, regs.rdi)?,
            to_dirfd: AT_FDCWD,
            to: read_path(mem, regs.rsi)?,
        },
        SyscallKind::Fcntl => {
            if regs.rsi != F_DUPFD && regs.rsi != F_DUPFD_CLOEXEC {
                return None;
            }
            SyscallDetail::FcntlDup {
                oldfd: regs.rdi as i32,
                newfd,
                cloexec: regs.rsi == F_DUPFD_CLOEXEC,
            }
        }
    })
}

fn read_path(mem: &dyn TraceMem, addr: u64) -> Option<PathBuf> {
    read_cstr(mem, addr).map(PathBuf::from)
}

fn read_cstr(mem: &dyn TraceMem, mut addr: u64) -> Option<String> {
    if addr == 0 {
        return None;
    }
    let mut bytes = Vec::new();
    while bytes.len() < MAX_PATH {
        let mut room = (MAX_PATH - bytes.len()).min(128);
        let mut buf = vec![0u8; room];
        while !mem.read_exact_at(addr, &mut buf[..room]) {
            if room == 1 {
                if bytes.is_empty() {
                    return None;
                }
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            room /= 2;
        }
        buf.truncate(room);
        if let Some(end) = buf.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&buf[..end]);
            return Some(String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.extend_from_slice(&buf);
        addr += room as u64;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_argv(mem: &dyn TraceMem, addr: u64) -> Vec<String> {
    let mut argv = Vec::new();
    if addr == 0 {
        return argv;
    }
    for index in 0..MAX_ARGV {
        let Some(pointer) = read_u64(mem, addr + (index as u64) * 8) else {
            break;
        };
        if pointer == 0 {
            break;
        }
        let Some(arg) = read_cstr(mem, pointer) else {
            break;
        };
        argv.push(arg);
    }
    argv
}

fn read_u64(mem: &dyn TraceMem, addr: u64) -> Option<u64> {
    let mut buf = [0u8; 8];
    mem.read_exact_at(addr, &mut buf)
        .then_some(u64::from_ne_bytes(buf))
}

fn read_sockaddr(mem: &dyn TraceMem, addr: u64, len: u64) -> Option<String> {
    if addr == 0 || len < 2 {
        return None;
    }
    let len = (len as usize).clamp(2, 128);
    let mut buf = vec![0u8; len];
    if !mem.read_exact_at(addr, &mut buf) {
        return None;
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    match family {
        AF_INET if buf.len() >= 8 => {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            Some(format_ipv4([buf[4], buf[5], buf[6], buf[7]], port))
        }
        AF_INET6 if buf.len() >= 24 => {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[8..24]);
            Some(format_ipv6(octets, port))
        }
        AF_UNIX => {
            let path = &buf[2..];
            let text = if path.first() == Some(&0) {
                let name = &path[1..];
                let end = name
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(name.len());
                format!("\0{}", String::from_utf8_lossy(&name[..end]))
            } else {
                let end = path
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(path.len());
                String::from_utf8_lossy(&path[..end]).into_owned()
            };
            Some(format_unix(&text))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracer::CLONE_FILES;

    #[test]
    fn bwrap_mounts_the_host_read_only() {
        let case = InputCase {
            name: "mounts".into(),
            argv: vec![],
            env: Default::default(),
            stdin: None,
            files: vec![],
        };
        let argv = wrapper_argv(
            SandboxBackend::Bwrap,
            Path::new("/work"),
            Path::new("/bin/true"),
            &case,
        );
        let has = |a: &str, b: &str| argv.windows(2).any(|pair| pair[0] == a && pair[1] == b);
        assert!(has("--ro-bind", "/"), "argv: {argv:?}");
        assert!(!has("--bind", "/"), "argv: {argv:?}");
        assert!(has("--bind", "/work"), "argv: {argv:?}");
    }

    fn mem_with(base: u64, data: &[u8]) -> MapMem {
        MapMem {
            base,
            data: data.to_vec(),
        }
    }

    fn regs(number: u64, rax: i64) -> Regs {
        Regs {
            orig_rax: number,
            rax: rax as u64,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        }
    }

    #[test]
    fn decodes_openat_path() {
        let bytes = b"/tmp/cfg\0".to_vec();
        let mem = mem_with(0x1000, &bytes);
        let mut regs = regs(257, 5);
        regs.rdi = (-100i64) as u64;
        regs.rsi = 0x1000;
        regs.rdx = 0;
        let call = decode_exit(7, &regs, &mem).unwrap();
        assert_eq!(
            call.detail,
            SyscallDetail::Openat {
                dirfd: AT_FDCWD,
                path: PathBuf::from("/tmp/cfg"),
                flags: 0,
                newfd: 5,
            }
        );
        let _ = bytes;
    }

    #[test]
    fn keeps_a_failed_connect() {
        let mut bytes = vec![0u8; 16];
        bytes[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
        bytes[2..4].copy_from_slice(&8080u16.to_be_bytes());
        bytes[4..8].copy_from_slice(&[10, 0, 0, 5]);
        let mem = mem_with(0x2000, &bytes);
        let mut regs = regs(42, -101);
        regs.rdi = 5;
        regs.rsi = 0x2000;
        regs.rdx = 16;
        let call = decode_exit(3, &regs, &mem).unwrap();
        assert_eq!(
            call.detail,
            SyscallDetail::Connect {
                fd: 5,
                addr: "10.0.0.5:8080".into(),
            }
        );
    }

    #[test]
    fn drops_a_failed_open() {
        let mut regs = regs(2, -2);
        regs.rdi = 0x1000;
        assert!(decode_exit(1, &regs, &EmptyMem).is_none());
    }

    #[test]
    fn fcntl_dup_is_kept_and_getfl_is_dropped() {
        let mut dup = regs(72, 8);
        dup.rdi = 4;
        dup.rsi = F_DUPFD;
        let call = decode_exit(1, &dup, &EmptyMem).unwrap();
        assert_eq!(
            call.detail,
            SyscallDetail::FcntlDup {
                oldfd: 4,
                newfd: 8,
                cloexec: false,
            }
        );

        let mut getfl = regs(72, 0);
        getfl.rsi = 3;
        assert!(decode_exit(1, &getfl, &EmptyMem).is_none());

        let mut cloexec = regs(72, 9);
        cloexec.rdi = 4;
        cloexec.rsi = F_DUPFD_CLOEXEC;
        let call = decode_exit(1, &cloexec, &EmptyMem).unwrap();
        assert_eq!(
            call.detail,
            SyscallDetail::FcntlDup {
                oldfd: 4,
                newfd: 9,
                cloexec: true,
            }
        );
    }

    #[test]
    fn clone_uses_clone_files_and_child_fork_is_dropped() {
        let mut clone_regs = regs(56, 42);
        clone_regs.rdi = CLONE_FILES;
        let call = decode_exit(1, &clone_regs, &EmptyMem).unwrap();
        assert_eq!(
            call.detail,
            SyscallDetail::Clone {
                child: 42,
                shares_files: true,
            }
        );
        assert!(decode_exit(1, &regs(57, 0), &EmptyMem).is_none());
    }

    #[test]
    fn refuses_a_file_that_escapes_the_work_dir() {
        let err = plant(Path::new("/tmp"), "../secret", b"no");
        assert!(err.is_err());
    }
}
