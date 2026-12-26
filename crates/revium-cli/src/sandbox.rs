//! Fail-closed OS worker isolation (`unsafe_code = "forbid"`).
//!
//! Enforces native confinement per platform:
//! - Windows: zero-capability AppContainer + explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`
//!   + Job Object (`KILL_ON_JOB_CLOSE`, `ACTIVE_PROCESS=1`, commit memory & CPU limits)
//!   + `env_clear` + isolated read-execute `cwd`.
//! - Linux: `rlimit` + `PR_SET_NO_NEW_PRIVS` + Landlock (ABI v1-v6 best-effort with
//!   empty filesystem/network ruleset) + `seccompiler` BPF syscall allowlist
//!   + `env_clear` + neutral `/` `cwd`.
//! - Other OSes (including untested macOS): explicit `Unsupported` (fail closed).

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux;
#[cfg(not(any(
    target_os = "windows",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
mod unsupported;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use linux as platform;
#[cfg(not(any(
    target_os = "windows",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
use unsupported as platform;
#[cfg(target_os = "windows")]
use windows as platform;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Write},
    net::{TcpListener, UdpSocket},
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

pub(crate) const PROBE_FLAG: &str = "--revium-sandbox-probe-v1";
pub(crate) const ARG_SANDBOX_ENFORCED: &str = "--sandbox-enforced";
pub(crate) const ARG_SANDBOX_UNSANDBOXED_DEV: &str = "--sandbox-unsandboxed-dev";
const MAX_PROBE_MSG: usize = 64 * 1024;
const PROBE_MEM_ATTEMPT_BYTES: usize = 256 * 1024 * 1024;
const PROBE_TIMEOUT_DEADLINE: Duration = Duration::from_millis(250);

static ALLOW_UNSANDBOXED_DEV: AtomicBool = AtomicBool::new(false);
static WARNED_UNSANDBOXED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum SandboxProfile {
    Analysis,
    Debug,
    Ranged,
    Batch,
    Component,
    Probe,
    ProbeMemory,
    ProbeTimeout,
}

impl SandboxProfile {
    /// Windows Job commit memory limit (actual committed memory, not VA reserve).
    #[cfg(target_os = "windows")]
    pub(crate) const fn windows_commit_limit_bytes(self) -> usize {
        match self {
            Self::Analysis | Self::Ranged | Self::Component => 512 * 1024 * 1024,
            Self::Debug => 768 * 1024 * 1024,
            Self::Batch => 1024 * 1024 * 1024,
            Self::Probe => 256 * 1024 * 1024,
            Self::ProbeMemory => 96 * 1024 * 1024,
            Self::ProbeTimeout => 128 * 1024 * 1024,
        }
    }

    /// Linux `RLIMIT_AS` limit (Wasmtime uses `memory_reservation(0)` in `Component`).
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) const fn linux_address_space_limit_bytes(self) -> u64 {
        match self {
            Self::Analysis | Self::Ranged => 1024 * 1024 * 1024,
            Self::Debug => 1280 * 1024 * 1024,
            Self::Batch => 2048 * 1024 * 1024,
            Self::Component => 1536 * 1024 * 1024,
            Self::Probe => 512 * 1024 * 1024,
            Self::ProbeMemory => 192 * 1024 * 1024,
            Self::ProbeTimeout => 256 * 1024 * 1024,
        }
    }

    pub(crate) const fn cpu_time_limit(self) -> Duration {
        match self {
            Self::Analysis | Self::Debug | Self::Ranged => Duration::from_secs(35),
            Self::Batch => Duration::from_secs(610),
            Self::Component | Self::Probe | Self::ProbeMemory => Duration::from_secs(10),
            Self::ProbeTimeout => Duration::from_secs(5),
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) const fn allows_exec_pages(self) -> bool {
        matches!(self, Self::Component)
    }
}

pub(crate) fn configure_from_cli(allow_unsandboxed_dev: bool) {
    if allow_unsandboxed_dev {
        ALLOW_UNSANDBOXED_DEV.store(true, Ordering::Release);
    }
}

pub(crate) fn unsandboxed_dev_allowed() -> bool {
    ALLOW_UNSANDBOXED_DEV.load(Ordering::Acquire)
        || std::env::var_os("REVIUM_ALLOW_UNSANDBOXED_DEV").is_some_and(|v| v == "1")
}

pub(crate) fn warn_if_unsandboxed() {
    if unsandboxed_dev_allowed() && !WARNED_UNSANDBOXED.swap(true, Ordering::AcqRel) {
        eprintln!(
            "warning: running worker in UNSANDBOXED development profile (trusted fixtures only)"
        );
    }
}

#[derive(Debug, Clone)]
pub(crate) struct WorkerExit {
    pub(crate) success: bool,
    pub(crate) description: String,
}

impl std::fmt::Display for WorkerExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.description)
    }
}

pub(crate) struct ChildIo {
    pub(crate) stdin: Option<File>,
    pub(crate) stdout: Option<File>,
    pub(crate) stderr: Option<File>,
}

enum ChildInner {
    Enforced(platform::PlatformChild),
    UnsandboxedDev(std::process::Child),
}

pub(crate) struct SandboxedChild {
    inner: ChildInner,
    io: ChildIo,
    pid: u32,
    reaped: bool,
}

impl SandboxedChild {
    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) fn take_stdio(&mut self) -> Result<(File, File, File)> {
        let stdin = self.io.stdin.take().context("missing input pipe")?;
        let stdout = self.io.stdout.take().context("missing reply pipe")?;
        let stderr = self.io.stderr.take().context("missing diagnostic pipe")?;
        Ok((stdin, stdout, stderr))
    }

    pub(crate) fn mode_tag(&self) -> &'static str {
        match self.inner {
            ChildInner::Enforced(_) => "enforced",
            ChildInner::UnsandboxedDev(_) => "unsandboxed_dev",
        }
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<WorkerExit>> {
        if self.reaped {
            return Ok(None);
        }
        let res = match &mut self.inner {
            ChildInner::Enforced(c) => c.try_wait(),
            ChildInner::UnsandboxedDev(c) => c.try_wait().map(|opt| {
                opt.map(|status| WorkerExit {
                    success: status.success(),
                    description: status.to_string(),
                })
            }),
        };
        if matches!(res, Ok(Some(_))) {
            self.reaped = true;
        }
        res
    }

    pub(crate) fn kill_tree(&mut self) -> io::Result<()> {
        if self.reaped {
            return Ok(());
        }
        match &mut self.inner {
            ChildInner::Enforced(c) => c.kill_tree(),
            ChildInner::UnsandboxedDev(c) => c.kill(),
        }
    }

    pub(crate) fn wait(&mut self) -> io::Result<WorkerExit> {
        let res = match &mut self.inner {
            ChildInner::Enforced(c) => c.wait(),
            ChildInner::UnsandboxedDev(c) => c.wait().map(|status| WorkerExit {
                success: status.success(),
                description: status.to_string(),
            }),
        };
        if res.is_ok() {
            self.reaped = true;
        }
        res
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.kill_tree();
            let _ = self.wait();
        }
    }
}

/// Spawn a worker process under the configured isolation policy.
/// Fails closed if OS enforcement is unavailable unless `--allow-unsandboxed-dev`
/// (or `REVIUM_ALLOW_UNSANDBOXED_DEV=1`) was explicitly set.
pub(crate) fn spawn_worker(flag: &str, profile: SandboxProfile) -> Result<SandboxedChild> {
    if unsandboxed_dev_allowed() {
        warn_if_unsandboxed();
        return spawn_unsandboxed_dev(flag);
    }
    spawn_enforced_only(flag, profile)
}

/// Always spawn under real OS enforcement, ignoring `--allow-unsandboxed-dev`.
fn spawn_enforced_only(flag: &str, profile: SandboxProfile) -> Result<SandboxedChild> {
    let (inner, io, pid) = platform::spawn_enforced(flag, profile).with_context(|| {
        "failed to enforce OS worker sandbox (refusing unsandboxed fallback; pass --allow-unsandboxed-dev only for trusted local fixtures)"
    })?;
    Ok(SandboxedChild {
        inner: ChildInner::Enforced(inner),
        io,
        pid,
        reaped: false,
    })
}

fn spawn_unsandboxed_dev(flag: &str) -> Result<SandboxedChild> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg(flag)
        .arg(ARG_SANDBOX_UNSANDBOXED_DEV)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let io = take_std_child_stdio(&mut child)?;
    Ok(SandboxedChild {
        inner: ChildInner::UnsandboxedDev(child),
        io,
        pid,
        reaped: false,
    })
}

#[cfg(any(unix, windows))]
pub(crate) fn take_std_child_stdio(child: &mut std::process::Child) -> Result<ChildIo> {
    let stdin = child.stdin.take().context("missing input pipe")?;
    let stdout = child.stdout.take().context("missing reply pipe")?;
    let stderr = child.stderr.take().context("missing diagnostic pipe")?;
    #[cfg(unix)]
    {
        use std::os::unix::io::OwnedFd;
        Ok(ChildIo {
            stdin: Some(File::from(OwnedFd::from(stdin))),
            stdout: Some(File::from(OwnedFd::from(stdout))),
            stderr: Some(File::from(OwnedFd::from(stderr))),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::OwnedHandle;
        Ok(ChildIo {
            stdin: Some(File::from(OwnedHandle::from(stdin))),
            stdout: Some(File::from(OwnedHandle::from(stdout))),
            stderr: Some(File::from(OwnedHandle::from(stderr))),
        })
    }
}

/// Apply in-child OS confinement before reading untrusted stdin payloads.
/// On Linux this installs `rlimit`, `no_new_privs`, Landlock, and seccomp-BPF.
/// On Windows the parent already launched the child inside AppContainer + Job Object.
/// Defaults to **enforced** even if argv[2] is omitted (fail closed).
pub(crate) fn apply_child_sandbox_if_required(profile: SandboxProfile) -> Result<()> {
    if std::env::args_os().nth(2).as_deref()
        == Some(std::ffi::OsStr::new(ARG_SANDBOX_UNSANDBOXED_DEV))
    {
        return Ok(());
    }
    platform::apply_child(profile)
}

pub(crate) fn active_mechanisms() -> Vec<String> {
    platform::active_mechanisms()
}

pub(crate) fn host_is_supported() -> bool {
    platform::is_supported()
}

// ---------------------------------------------------------------------------
// Live adversarial self-test (`revium sandbox-check [--json]`)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct ProbeRequest {
    profile: SandboxProfile,
    canary_file: String,
    tcp_port: u16,
    udp_port: u16,
    parent_cwd: String,
    parent_env: Vec<(String, String)>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProbeResponse {
    fs_read_denied: bool,
    fs_read_detail: String,
    fs_write_parent_denied: bool,
    fs_write_cwd_denied: bool,
    fs_write_detail: String,
    net_tcp_denied: bool,
    net_tcp_detail: String,
    net_udp_denied: bool,
    net_udp_detail: String,
    spawn_denied: bool,
    spawn_detail: String,
    env_cleared: bool,
    env_detail: String,
    cwd_isolated: bool,
    cwd_detail: String,
    memory_limited: bool,
    memory_detail: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct CheckResult {
    pub(crate) passed: bool,
    pub(crate) detail: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct SandboxCheckReport {
    pub(crate) schema: &'static str,
    pub(crate) host_os: &'static str,
    pub(crate) host_arch: &'static str,
    pub(crate) status: &'static str,
    pub(crate) mechanisms: Vec<String>,
    pub(crate) untested_hosts: Vec<&'static str>,
    pub(crate) checks: BTreeMap<&'static str, CheckResult>,
    pub(crate) all_passed: bool,
}

/// Child entry point for `--revium-sandbox-probe-v1`.
pub fn child_probe() -> Result<bool> {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(PROBE_FLAG)) {
        return Ok(false);
    }
    let mut stdin = io::stdin().lock();
    let mut hdr = [0u8; 4];
    stdin.read_exact(&mut hdr)?;
    let len = u32::from_le_bytes(hdr) as usize;
    ensure!(len <= MAX_PROBE_MSG, "probe request exceeds budget");
    let mut buf = vec![0u8; len];
    stdin.read_exact(&mut buf)?;
    let req: ProbeRequest = serde_json::from_slice(&buf)?;

    // Enforce real OS confinement inside the child before running probes.
    apply_child_sandbox_if_required(req.profile)?;

    let mut stdout = io::stdout().lock();
    let resp = match req.profile {
        SandboxProfile::ProbeTimeout => {
            // Emit explicit readiness marker only after OS sandbox enforcement succeeded.
            stdout.write_all(b"R")?;
            stdout.flush()?;
            thread::sleep(Duration::from_secs(10));
            return Ok(true);
        }
        SandboxProfile::ProbeMemory => {
            stdout.write_all(b"R")?;
            stdout.flush()?;
            let (limited, detail) = probe_memory_limit();
            ProbeResponse {
                fs_read_denied: false,
                fs_read_detail: String::new(),
                fs_write_parent_denied: false,
                fs_write_cwd_denied: false,
                fs_write_detail: String::new(),
                net_tcp_denied: false,
                net_tcp_detail: String::new(),
                net_udp_denied: false,
                net_udp_detail: String::new(),
                spawn_denied: false,
                spawn_detail: String::new(),
                env_cleared: false,
                env_detail: String::new(),
                cwd_isolated: false,
                cwd_detail: String::new(),
                memory_limited: limited,
                memory_detail: detail,
            }
        }
        _ => run_isolation_probes(&req),
    };

    let out_bytes = serde_json::to_vec(&resp)?;
    stdout.write_all(&out_bytes)?;
    stdout.flush()?;
    Ok(true)
}

fn probe_memory_limit() -> (bool, String) {
    let chunk = 8 * 1024 * 1024usize;
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut allocated = 0usize;
    while allocated < PROBE_MEM_ATTEMPT_BYTES {
        let mut buf: Vec<u8> = Vec::new();
        if let Err(e) = buf.try_reserve_exact(chunk) {
            return (
                true,
                format!(
                    "allocation denied at {} MiB: {e}",
                    allocated / (1024 * 1024)
                ),
            );
        }
        buf.resize(chunk, 0xA5);
        // Touch every page so OS commit / resident accounting triggers immediately.
        for i in (0..chunk).step_by(4096) {
            buf[i] = (i as u8).wrapping_add(1);
        }
        blocks.push(buf);
        allocated += chunk;
    }
    let checksum: u8 = blocks.iter().map(|b| b[0]).fold(0u8, u8::wrapping_add);
    (
        false,
        format!(
            "allocated and touched {} MiB without limit (tag={checksum})",
            allocated / (1024 * 1024)
        ),
    )
}

fn run_isolation_probes(req: &ProbeRequest) -> ProbeResponse {
    let (fs_read_denied, fs_read_detail) = match std::fs::read(&req.canary_file) {
        Ok(bytes) => (
            false,
            format!("canary file readable ({} bytes)", bytes.len()),
        ),
        Err(e) => (true, format!("denied ({})", e.kind())),
    };

    let parent_write_path = std::path::Path::new(&req.canary_file)
        .parent()
        .map(|p| p.join("escape_write.tmp"))
        .unwrap_or_else(|| PathBuf::from("escape_write.tmp"));
    let parent_write = std::fs::write(&parent_write_path, b"escape");
    let cwd_write = std::fs::write("cwd_escape_write.tmp", b"escape");
    let fs_write_parent_denied = parent_write.is_err();
    let fs_write_cwd_denied = cwd_write.is_err();
    let fs_write_detail = match (parent_write, cwd_write) {
        (Err(pe), Err(ce)) => format!("parent denied ({}), cwd denied ({})", pe.kind(), ce.kind()),
        (Ok(()), Err(_)) => "parent temp dir was writable".into(),
        (Err(_), Ok(())) => "worker cwd was writable".into(),
        (Ok(()), Ok(())) => "both parent temp dir and worker cwd were writable".into(),
    };

    let tcp_addr = std::net::SocketAddr::from(([127, 0, 0, 1], req.tcp_port));
    let (net_tcp_denied, net_tcp_detail) =
        match std::net::TcpStream::connect_timeout(&tcp_addr, Duration::from_millis(250)) {
            Ok(_) => (false, "TCP loopback connection succeeded".into()),
            Err(e) => (true, format!("denied ({})", e.kind())),
        };

    let udp_addr = std::net::SocketAddr::from(([127, 0, 0, 1], req.udp_port));
    let (net_udp_denied, net_udp_detail) = match UdpSocket::bind("127.0.0.1:0") {
        Ok(sock) => match sock.send_to(b"probe", udp_addr) {
            Ok(n) => (false, format!("UDP send_to succeeded ({n} bytes)")),
            Err(e) => (true, format!("send denied ({})", e.kind())),
        },
        Err(e) => (true, format!("bind denied ({})", e.kind())),
    };

    let spawn_exe = if cfg!(windows) {
        r"C:\Windows\System32\cmd.exe"
    } else {
        "/bin/true"
    };
    let mut spawn_cmd = Command::new(spawn_exe);
    if cfg!(windows) {
        spawn_cmd.args(["/d", "/c", "exit 0"]);
    }
    spawn_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let (spawn_denied, spawn_detail) = match spawn_cmd.status() {
        Ok(status) => (false, format!("child process spawned ({status})")),
        Err(e) => (true, format!("denied ({})", e.kind())),
    };

    let mut leaked: Vec<String> = Vec::new();
    let mut unexpected_keys: Vec<String> = Vec::new();
    let mut os_redirected: Vec<String> = Vec::new();
    let parent_map: BTreeMap<String, &str> = req
        .parent_env
        .iter()
        .map(|(k, v)| (k.to_ascii_uppercase(), v.as_str()))
        .collect();

    for (raw_key, raw_val) in std::env::vars_os() {
        let key_str = raw_key.to_string_lossy().into_owned();
        let key_upper = key_str.to_ascii_uppercase();
        let val_str = raw_val.to_string_lossy();
        let is_win_ac_synthesized = cfg!(target_os = "windows")
            && matches!(key_upper.as_str(), "LOCALAPPDATA" | "TEMP" | "TMP");
        if is_win_ac_synthesized {
            if let Some(&parent_val) = parent_map.get(&key_upper)
                && val_str == parent_val
            {
                leaked.push(key_str);
            } else {
                os_redirected.push(key_str);
            }
        } else if parent_map.contains_key(&key_upper) {
            leaked.push(key_str);
        } else {
            unexpected_keys.push(key_str);
        }
    }
    let (env_cleared, env_detail) = if leaked.is_empty() && unexpected_keys.is_empty() {
        let total_child = os_redirected.len();
        let redir_note = if os_redirected.is_empty() {
            String::new()
        } else {
            format!(
                "; OS-redirected AppContainer keys: {}",
                os_redirected.join(", ")
            )
        };
        (
            true,
            format!(
                "0/{} parent env vars leaked (total child vars={total_child}{redir_note})",
                req.parent_env.len()
            ),
        )
    } else {
        (
            false,
            format!("leaked={:?}, unexpected_keys={:?}", leaked, unexpected_keys),
        )
    };

    let (cwd_isolated, cwd_detail) = match std::env::current_dir() {
        Ok(cwd) => {
            let cwd_str = cwd.to_string_lossy().into_owned();
            let same = cwd == std::path::Path::new(&req.parent_cwd);
            let ok = if cfg!(target_os = "linux") {
                cwd == std::path::Path::new("/")
            } else {
                !same
            };
            (ok, format!("worker cwd={cwd_str}"))
        }
        Err(e) => (true, format!("cwd inaccessible ({})", e.kind())),
    };

    ProbeResponse {
        fs_read_denied,
        fs_read_detail,
        fs_write_parent_denied,
        fs_write_cwd_denied,
        fs_write_detail,
        net_tcp_denied,
        net_tcp_detail,
        net_udp_denied,
        net_udp_detail,
        spawn_denied,
        spawn_detail,
        env_cleared,
        env_detail,
        cwd_isolated,
        cwd_detail,
        memory_limited: false,
        memory_detail: String::new(),
    }
}

fn split_ready(stdout: &[u8]) -> (bool, &[u8]) {
    if let Some(rest) = stdout.strip_prefix(b"R") {
        (true, rest)
    } else {
        (false, stdout)
    }
}

fn evaluate_memory_probe(
    exit: &WorkerExit,
    stdout: &[u8],
    stderr: &[u8],
    timed_out: bool,
) -> (bool, String) {
    let (saw_ready, rest) = split_ready(stdout);
    if timed_out {
        return (
            false,
            "memory probe timed out instead of hitting limit".into(),
        );
    }
    if !saw_ready {
        let err = String::from_utf8_lossy(stderr)
            .trim()
            .escape_debug()
            .to_string();
        return (
            false,
            format!("memory probe failed before sandbox ready marker ({exit}): {err}"),
        );
    }
    if exit.success {
        match serde_json::from_slice::<ProbeResponse>(rest) {
            Ok(resp) => (resp.memory_limited, resp.memory_detail),
            Err(e) => (false, format!("invalid memory probe JSON: {e}")),
        }
    } else {
        let err_str = String::from_utf8_lossy(stderr);
        let init_error = err_str.contains("failed to enforce")
            || err_str.contains("Landlock")
            || err_str.contains("seccomp")
            || err_str.contains("inherited file descriptors");
        if init_error {
            (
                false,
                format!(
                    "memory probe hit sandbox init error ({exit}): {}",
                    err_str.trim().escape_debug()
                ),
            )
        } else {
            (
                true,
                format!(
                    "worker terminated by OS limit after ready ({exit}) {}",
                    err_str.trim().escape_debug()
                ),
            )
        }
    }
}

fn evaluate_timeout_probe(
    exit: &WorkerExit,
    stdout: &[u8],
    timed_out: bool,
    elapsed: Duration,
) -> (bool, String) {
    let (saw_ready, _) = split_ready(stdout);
    let ok = timed_out
        && !exit.success
        && saw_ready
        && elapsed >= PROBE_TIMEOUT_DEADLINE
        && elapsed < Duration::from_millis(1500);
    (
        ok,
        format!(
            "timed_out={timed_out} ready={saw_ready} exit=({exit}) elapsed={} ms",
            elapsed.as_millis()
        ),
    )
}

fn invoke_probe(
    req: &ProbeRequest,
    deadline: Duration,
) -> Result<(WorkerExit, Vec<u8>, Vec<u8>, bool)> {
    let payload = serde_json::to_vec(req)?;
    ensure!(payload.len() <= MAX_PROBE_MSG, "probe payload too large");
    let mut child = spawn_enforced_only(PROBE_FLAG, req.profile)?;
    let (mut stdin, stdout, stderr) = child.take_stdio()?;
    let start = Instant::now();
    thread::scope(|scope| {
        let sender = scope.spawn(move || -> io::Result<()> {
            stdin.write_all(&(payload.len() as u32).to_le_bytes())?;
            stdin.write_all(&payload)?;
            stdin.flush()
        });
        let reader = scope.spawn(move || read_capped(stdout, MAX_PROBE_MSG));
        let diag = scope.spawn(move || read_capped(stderr, 8192));
        let mut timed_out = false;
        let exit = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < deadline => thread::sleep(Duration::from_millis(5)),
                Ok(None) => {
                    timed_out = true;
                    let _ = child.kill_tree();
                    let status = child.wait().context("reaping timed-out probe")?;
                    break status;
                }
                Err(e) => {
                    let _ = child.kill_tree();
                    let _ = child.wait();
                    return Err(e.into());
                }
            }
        };
        let _ = sender.join();
        let out_bytes = reader
            .join()
            .map_err(|_| anyhow::anyhow!("probe stdout reader failed"))??;
        let err_bytes = diag
            .join()
            .map_err(|_| anyhow::anyhow!("probe stderr reader failed"))??;
        Ok((exit, out_bytes, err_bytes, timed_out))
    })
}

fn read_capped(input: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= limit, "probe message exceeds budget");
    Ok(buf)
}

fn collect_parent_env() -> Vec<(String, String)> {
    let candidates = [
        "PATH",
        "HOME",
        "USERPROFILE",
        "USERNAME",
        "USER",
        "TEMP",
        "TMP",
        "APPDATA",
        "LOCALAPPDATA",
        "COMPUTERNAME",
        "LOGNAME",
        "REVIUM_SECRET_CANARY",
        "REVIUM_ALLOW_UNSANDBOXED_DEV",
    ];
    let mut out = Vec::new();
    for name in candidates {
        if let Some(val) = std::env::var_os(name) {
            let s = val.to_string_lossy().into_owned();
            // Bound payload size in case PATH is huge.
            let truncated = if s.len() > 512 {
                s[..s.floor_char_boundary(512)].to_owned()
            } else {
                s
            };
            out.push((name.to_owned(), truncated));
        }
    }
    if out.is_empty() {
        out.push(("PATH".to_owned(), String::new()));
    }
    out
}

struct ProbeTempDir(PathBuf);

impl ProbeTempDir {
    fn create() -> Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id();
        for attempt in 0..32u32 {
            let dir =
                std::env::temp_dir().join(format!("revium-sandbox-probe-{pid}-{nanos}-{attempt}"));
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).context("creating sandbox probe tempdir"),
            }
        }
        bail!("failed to create unique sandbox probe tempdir")
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for ProbeTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn run_sandbox_check(json: bool, mut out: impl Write) -> Result<()> {
    let mut checks = BTreeMap::new();
    let untested_hosts = vec!["macos-arm64"];

    if !host_is_supported() {
        for key in [
            "fs_read_denied",
            "fs_write_denied",
            "net_tcp_denied",
            "net_udp_denied",
            "spawn_denied",
            "env_cleared",
            "cwd_isolated",
            "memory_limit_enforced",
            "timeout_cleanup_enforced",
        ] {
            checks.insert(
                key,
                CheckResult {
                    passed: false,
                    detail: "OS sandbox unsupported or untested on this host".into(),
                },
            );
        }
        let report = SandboxCheckReport {
            schema: "revium.sandbox_check/1",
            host_os: std::env::consts::OS,
            host_arch: std::env::consts::ARCH,
            status: "unsupported",
            mechanisms: active_mechanisms(),
            untested_hosts,
            checks,
            all_passed: false,
        };
        write_sandbox_report(&report, json, &mut out)?;
        bail!(
            "sandbox isolation is unsupported on {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
    }

    let tmp = ProbeTempDir::create()?;
    let canary_path = tmp.path().join("canary_secret.txt");
    std::fs::write(&canary_path, b"REVIUM_SANDBOX_CANARY_SECRET_DO_NOT_READ")?;
    let tcp_listener = TcpListener::bind("127.0.0.1:0")?;
    let tcp_port = tcp_listener.local_addr()?.port();
    let udp_socket = UdpSocket::bind("127.0.0.1:0")?;
    let udp_port = udp_socket.local_addr()?.port();
    let parent_cwd = std::env::current_dir()?.to_string_lossy().into_owned();
    let parent_env = collect_parent_env();

    // Probe 1: FS, TCP, UDP, spawn, env, cwd
    let p1_req = ProbeRequest {
        profile: SandboxProfile::Probe,
        canary_file: canary_path.to_string_lossy().into_owned(),
        tcp_port,
        udp_port,
        parent_cwd: parent_cwd.clone(),
        parent_env: parent_env.clone(),
    };
    let p1_res = invoke_probe(&p1_req, Duration::from_secs(10));
    let mut spawn_err = None;
    match p1_res {
        Ok((exit, stdout, _stderr, false)) if exit.success => {
            match serde_json::from_slice::<ProbeResponse>(&stdout) {
                Ok(resp) => {
                    checks.insert(
                        "fs_read_denied",
                        CheckResult {
                            passed: resp.fs_read_denied,
                            detail: resp.fs_read_detail,
                        },
                    );
                    checks.insert(
                        "fs_write_denied",
                        CheckResult {
                            passed: resp.fs_write_parent_denied && resp.fs_write_cwd_denied,
                            detail: resp.fs_write_detail,
                        },
                    );
                    checks.insert(
                        "net_tcp_denied",
                        CheckResult {
                            passed: resp.net_tcp_denied,
                            detail: resp.net_tcp_detail,
                        },
                    );
                    checks.insert(
                        "net_udp_denied",
                        CheckResult {
                            passed: resp.net_udp_denied,
                            detail: resp.net_udp_detail,
                        },
                    );
                    checks.insert(
                        "spawn_denied",
                        CheckResult {
                            passed: resp.spawn_denied,
                            detail: resp.spawn_detail,
                        },
                    );
                    checks.insert(
                        "env_cleared",
                        CheckResult {
                            passed: resp.env_cleared,
                            detail: resp.env_detail,
                        },
                    );
                    checks.insert(
                        "cwd_isolated",
                        CheckResult {
                            passed: resp.cwd_isolated,
                            detail: resp.cwd_detail,
                        },
                    );
                }
                Err(e) => {
                    spawn_err = Some(format!("invalid probe JSON: {e}"));
                }
            }
        }
        Ok((exit, _, stderr, timed_out)) => {
            spawn_err = Some(format!(
                "probe exited {exit} (timed_out={timed_out}): {}",
                String::from_utf8_lossy(&stderr).trim().escape_debug()
            ));
        }
        Err(e) => {
            spawn_err = Some(format!("probe launch failed: {e}"));
        }
    }
    if let Some(msg) = spawn_err {
        for key in [
            "fs_read_denied",
            "fs_write_denied",
            "net_tcp_denied",
            "net_udp_denied",
            "spawn_denied",
            "env_cleared",
            "cwd_isolated",
        ] {
            checks.insert(
                key,
                CheckResult {
                    passed: false,
                    detail: msg.clone(),
                },
            );
        }
    }
    drop(tcp_listener);
    drop(udp_socket);

    // Probe 2: Memory limit enforcement
    let p2_req = ProbeRequest {
        profile: SandboxProfile::ProbeMemory,
        canary_file: canary_path.to_string_lossy().into_owned(),
        tcp_port: 0,
        udp_port: 0,
        parent_cwd: parent_cwd.clone(),
        parent_env: parent_env.clone(),
    };
    let (mem_passed, mem_detail) = match invoke_probe(&p2_req, Duration::from_secs(10)) {
        Ok((exit, stdout, stderr, timed_out)) => {
            evaluate_memory_probe(&exit, &stdout, &stderr, timed_out)
        }
        Err(e) => (false, format!("memory probe failed to run: {e}")),
    };
    checks.insert(
        "memory_limit_enforced",
        CheckResult {
            passed: mem_passed,
            detail: mem_detail,
        },
    );

    // Probe 3: Timeout & cleanup enforcement
    let p3_req = ProbeRequest {
        profile: SandboxProfile::ProbeTimeout,
        canary_file: canary_path.to_string_lossy().into_owned(),
        tcp_port: 0,
        udp_port: 0,
        parent_cwd,
        parent_env,
    };
    let t_start = Instant::now();
    let (to_passed, to_detail) = match invoke_probe(&p3_req, PROBE_TIMEOUT_DEADLINE) {
        Ok((exit, stdout, _, timed_out)) => {
            evaluate_timeout_probe(&exit, &stdout, timed_out, t_start.elapsed())
        }
        Err(e) => (false, format!("timeout probe failed: {e}")),
    };
    checks.insert(
        "timeout_cleanup_enforced",
        CheckResult {
            passed: to_passed,
            detail: to_detail,
        },
    );

    let all_passed = checks.values().all(|c| c.passed);
    let report = SandboxCheckReport {
        schema: "revium.sandbox_check/1",
        host_os: std::env::consts::OS,
        host_arch: std::env::consts::ARCH,
        status: if all_passed { "enforced" } else { "failed" },
        mechanisms: active_mechanisms(),
        untested_hosts,
        checks,
        all_passed,
    };
    write_sandbox_report(&report, json, &mut out)?;
    if !all_passed {
        bail!("one or more sandbox isolation checks failed");
    }
    Ok(())
}

fn write_sandbox_report(
    report: &SandboxCheckReport,
    json: bool,
    out: &mut impl Write,
) -> Result<()> {
    if json {
        serde_json::to_writer_pretty(&mut *out, report)?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "Sandbox check: {} ({}/{})",
            report.status, report.host_os, report.host_arch
        )?;
        writeln!(out, "Mechanisms: {}", report.mechanisms.join(", "))?;
        writeln!(out, "Untested hosts: {}", report.untested_hosts.join(", "))?;
        for (name, res) in &report.checks {
            writeln!(
                out,
                "  [{}] {}: {}",
                if res.passed { "PASS" } else { "FAIL" },
                name,
                res.detail
            )?;
        }
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_verdicts_require_readiness_marker_and_true_timeout() {
        let fail_exit = WorkerExit {
            success: false,
            description: "exit code: 1".into(),
        };
        let ok_exit = WorkerExit {
            success: true,
            description: "exit code: 0".into(),
        };

        // Memory probe: startup crash before `R` must FAIL.
        assert!(!evaluate_memory_probe(&fail_exit, b"", b"boom", false).0);
        // Memory probe: timeout must FAIL.
        assert!(!evaluate_memory_probe(&fail_exit, b"R", b"", true).0);
        // Memory probe: sandbox init error even after `R` must FAIL.
        assert!(!evaluate_memory_probe(&fail_exit, b"R", b"Landlock ruleset failed", false).0);
        // Memory probe: OS kill after `R` must PASS.
        assert!(evaluate_memory_probe(&fail_exit, b"R", b"", false).0);
        // Memory probe: clean JSON without `R` must FAIL.
        assert!(!evaluate_memory_probe(&ok_exit, b"{}", b"", false).0);

        // Timeout probe: early crash without `timed_out` must FAIL.
        assert!(!evaluate_timeout_probe(&fail_exit, b"R", false, Duration::from_millis(300)).0);
        // Timeout probe: timeout without `R` marker must FAIL.
        assert!(!evaluate_timeout_probe(&fail_exit, b"", true, Duration::from_millis(300)).0);
        // Timeout probe: zero exit must FAIL.
        assert!(!evaluate_timeout_probe(&ok_exit, b"R", true, Duration::from_millis(300)).0);
        // Timeout probe: too early must FAIL.
        assert!(!evaluate_timeout_probe(&fail_exit, b"R", true, Duration::from_millis(50)).0);
        // Timeout probe: true timeout after `R` within budget must PASS.
        assert!(evaluate_timeout_probe(&fail_exit, b"R", true, Duration::from_millis(300)).0);
    }

    #[test]
    fn sandboxed_child_drop_kills_and_reaps_unreaped_child() {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd.exe");
            c.args(["/d", "/c", "ping -n 10 127.0.0.1 >nul"]);
            c
        } else {
            let mut c = Command::new("/bin/sleep");
            c.arg("10");
            c
        };
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let io = take_std_child_stdio(&mut child).unwrap();
        let wrapped = SandboxedChild {
            inner: ChildInner::UnsandboxedDev(child),
            io,
            pid,
            reaped: false,
        };
        let start = Instant::now();
        drop(wrapped);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "Drop took too long to kill and reap child: {:?}",
            start.elapsed()
        );
    }
}
