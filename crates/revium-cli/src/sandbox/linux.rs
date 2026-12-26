//! Linux worker isolation via `rustix`, `landlock`, and `seccompiler` (`unsafe_code = "forbid"`).
//!
//! Enforcement sequence inside the child process before reading untrusted stdin:
//! 1. `setrlimit` (`CORE=0`, `FSIZE=0`, `CPU`, `AS`)
//! 2. `prctl(PR_SET_NO_NEW_PRIVS, 1)`
//! 3. Landlock empty ruleset (denies filesystem access, TCP bind/connect on v4+,
//!    and signals/abstract Unix sockets on v6+)
//! 4. `seccompiler` BPF syscall allowlist (default `EPERM`; blocks fs open,
//!    all socket/network families, fork/clone/execve, and `PROT_EXEC` on non-JIT workers)

use super::{ARG_SANDBOX_ENFORCED, ChildIo, SandboxProfile, WorkerExit, take_std_child_stdio};
use anyhow::{Context, Result, bail, ensure};
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus,
    Scope,
};
use rustix::process::{Resource, Rlimit, setrlimit};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};
use std::{
    collections::BTreeMap,
    io,
    process::{Command, Stdio},
};

const PROT_EXEC_BIT: u64 = 0x4;
const EPERM: u32 = 1;

#[cfg(target_arch = "x86_64")]
mod sys {
    pub const READ: i64 = 0;
    pub const WRITE: i64 = 1;
    pub const CLOSE: i64 = 3;
    pub const FSTAT: i64 = 5;
    pub const POLL: i64 = 7;
    pub const LSEEK: i64 = 8;
    pub const MMAP: i64 = 9;
    pub const MPROTECT: i64 = 10;
    pub const MUNMAP: i64 = 11;
    pub const BRK: i64 = 12;
    pub const RT_SIGACTION: i64 = 13;
    pub const RT_SIGPROCMASK: i64 = 14;
    pub const RT_SIGRETURN: i64 = 15;
    pub const PREAD64: i64 = 17;
    pub const READV: i64 = 19;
    pub const WRITEV: i64 = 20;
    pub const SCHED_YIELD: i64 = 24;
    pub const MREMAP: i64 = 25;
    pub const MADVISE: i64 = 28;
    pub const NANOSLEEP: i64 = 35;
    pub const GETPID: i64 = 39;
    pub const EXIT: i64 = 60;
    pub const FCNTL: i64 = 72;
    pub const GETCWD: i64 = 79;
    pub const GETUID: i64 = 102;
    pub const GETGID: i64 = 104;
    pub const GETEUID: i64 = 107;
    pub const GETEGID: i64 = 108;
    pub const SIGALTSTACK: i64 = 131;
    pub const GETTID: i64 = 186;
    pub const FUTEX: i64 = 202;
    pub const SCHED_GETAFFINITY: i64 = 204;
    pub const RESTART_SYSCALL: i64 = 219;
    pub const CLOCK_GETTIME: i64 = 228;
    pub const CLOCK_GETRES: i64 = 229;
    pub const CLOCK_NANOSLEEP: i64 = 230;
    pub const EXIT_GROUP: i64 = 231;
    pub const PPOLL: i64 = 271;
    pub const SET_ROBUST_LIST: i64 = 273;
    pub const GETRANDOM: i64 = 318;
    pub const RSEQ: i64 = 334;
}

#[cfg(target_arch = "aarch64")]
mod sys {
    pub const READ: i64 = 63;
    pub const WRITE: i64 = 64;
    pub const CLOSE: i64 = 57;
    pub const FSTAT: i64 = 80;
    pub const LSEEK: i64 = 62;
    pub const MMAP: i64 = 222;
    pub const MPROTECT: i64 = 226;
    pub const MUNMAP: i64 = 215;
    pub const BRK: i64 = 214;
    pub const RT_SIGACTION: i64 = 134;
    pub const RT_SIGPROCMASK: i64 = 135;
    pub const RT_SIGRETURN: i64 = 139;
    pub const PREAD64: i64 = 67;
    pub const READV: i64 = 65;
    pub const WRITEV: i64 = 66;
    pub const SCHED_YIELD: i64 = 124;
    pub const MREMAP: i64 = 216;
    pub const MADVISE: i64 = 233;
    pub const NANOSLEEP: i64 = 101;
    pub const GETPID: i64 = 172;
    pub const EXIT: i64 = 93;
    pub const FCNTL: i64 = 25;
    pub const GETCWD: i64 = 17;
    pub const GETUID: i64 = 174;
    pub const GETGID: i64 = 176;
    pub const GETEUID: i64 = 175;
    pub const GETEGID: i64 = 177;
    pub const SIGALTSTACK: i64 = 132;
    pub const GETTID: i64 = 178;
    pub const FUTEX: i64 = 98;
    pub const SCHED_GETAFFINITY: i64 = 123;
    pub const RESTART_SYSCALL: i64 = 128;
    pub const CLOCK_GETTIME: i64 = 113;
    pub const CLOCK_GETRES: i64 = 114;
    pub const CLOCK_NANOSLEEP: i64 = 115;
    pub const EXIT_GROUP: i64 = 94;
    pub const PPOLL: i64 = 73;
    pub const SET_ROBUST_LIST: i64 = 99;
    pub const GETRANDOM: i64 = 278;
    pub const RSEQ: i64 = 293;
}

pub(super) struct PlatformChild {
    child: std::process::Child,
}

impl PlatformChild {
    pub(super) fn try_wait(&mut self) -> io::Result<Option<WorkerExit>> {
        self.child.try_wait().map(|opt| {
            opt.map(|status| WorkerExit {
                success: status.success(),
                description: status.to_string(),
            })
        })
    }

    pub(super) fn kill_tree(&mut self) -> io::Result<()> {
        self.child.kill()
    }

    pub(super) fn wait(&mut self) -> io::Result<WorkerExit> {
        self.child.wait().map(|status| WorkerExit {
            success: status.success(),
            description: status.to_string(),
        })
    }
}

fn detect_landlock_abi() -> Option<ABI> {
    for abi in [ABI::V6, ABI::V5, ABI::V4, ABI::V3, ABI::V2, ABI::V1] {
        let mut rs = Ruleset::default().set_compatibility(CompatLevel::HardRequirement);
        let Ok(next) = rs.handle_access(AccessFs::from_all(abi)) else {
            continue;
        };
        rs = next;
        if abi >= ABI::V4 {
            let Ok(next) = rs.handle_access(AccessNet::from_all(abi)) else {
                continue;
            };
            rs = next;
        }
        if abi >= ABI::V6 {
            let Ok(next) = rs.scope(Scope::from_all(abi)) else {
                continue;
            };
            rs = next;
        }
        if rs.create().is_ok() {
            return Some(abi);
        }
    }
    None
}

pub(super) fn is_supported() -> bool {
    detect_landlock_abi().is_some() && target_arch().is_ok()
}

pub(super) fn active_mechanisms() -> Vec<String> {
    let ll = match detect_landlock_abi() {
        Some(abi) => format!("linux_landlock_v{}", abi_number(abi)),
        None => "linux_landlock_unavailable".into(),
    };
    vec![
        ll,
        "linux_seccomp_bpf".into(),
        "linux_rlimit".into(),
        "linux_no_new_privs".into(),
        "env_clear".into(),
        "neutral_cwd".into(),
    ]
}

fn abi_number(abi: ABI) -> u32 {
    match abi {
        ABI::Unsupported => 0,
        ABI::V1 => 1,
        ABI::V2 => 2,
        ABI::V3 => 3,
        ABI::V4 => 4,
        ABI::V5 => 5,
        ABI::V6 => 6,
        ABI::V7 => 7,
        ABI::V8 => 8,
        ABI::V9 => 9,
        ABI::V10 => 10,
        _ => 1,
    }
}

fn target_arch() -> Result<TargetArch> {
    std::env::consts::ARCH.try_into().map_err(|_| {
        anyhow::anyhow!(
            "unsupported architecture for seccomp: {}",
            std::env::consts::ARCH
        )
    })
}

pub(super) fn spawn_enforced(
    flag: &str,
    _profile: SandboxProfile,
) -> Result<(PlatformChild, ChildIo, u32)> {
    if !is_supported() {
        bail!("Linux Landlock or seccomp target architecture is unavailable on this kernel");
    }
    let mut child = Command::new(std::env::current_exe()?)
        .arg(flag)
        .arg(ARG_SANDBOX_ENFORCED)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning sandboxed Linux worker")?;
    let pid = child.id();
    let io = take_std_child_stdio(&mut child)?;
    Ok((PlatformChild { child }, io, pid))
}

const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;

fn verify_inherited_fds() -> Result<()> {
    let rd = std::fs::read_dir("/proc/self/fd")
        .context("enumerating /proc/self/fd to verify inherited descriptors")?;
    let mut fds = Vec::new();
    for entry in rd {
        let entry = entry.context("reading /proc/self/fd entry")?;
        if let Some(name) = entry.file_name().to_str()
            && let Ok(fd) = name.parse::<i32>()
        {
            fds.push(fd);
        }
    }
    // `rd` is now dropped and its directory FD is closed.
    let has_stdio = [0, 1, 2].iter().all(|std_fd| fds.contains(std_fd));
    let extra_fds: Vec<i32> = fds.iter().copied().filter(|&fd| fd > 2).collect();
    ensure!(
        has_stdio && fds.len() <= 4 && extra_fds.len() <= 1,
        "unexpected inherited file descriptors in worker: {fds:?}"
    );
    Ok(())
}

pub(super) fn apply_child(profile: SandboxProfile) -> Result<()> {
    // 0. Verify no extra file descriptors leaked across exec before closing down FS.
    verify_inherited_fds()?;

    // 1. Resource limits
    let nofile_cap: u64 = if matches!(profile, SandboxProfile::Component) {
        32
    } else {
        16
    };
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(nofile_cap),
            maximum: Some(nofile_cap),
        },
    )
    .context("setting RLIMIT_NOFILE")?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .context("setting RLIMIT_CORE=0")?;
    setrlimit(
        Resource::Fsize,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .context("setting RLIMIT_FSIZE=0")?;
    let cpu_secs = profile.cpu_time_limit().as_secs().max(1);
    setrlimit(
        Resource::Cpu,
        Rlimit {
            current: Some(cpu_secs),
            maximum: Some(cpu_secs),
        },
    )
    .context("setting RLIMIT_CPU")?;
    let as_bytes = profile.linux_address_space_limit_bytes();
    setrlimit(
        Resource::As,
        Rlimit {
            current: Some(as_bytes),
            maximum: Some(as_bytes),
        },
    )
    .context("setting RLIMIT_AS")?;

    // 2. Prevent privilege escalation
    rustix::thread::set_no_new_privs(true).context("setting PR_SET_NO_NEW_PRIVS")?;

    // 3. Landlock deny-all ruleset (filesystem + TCP net on v4+ + scope on v6+)
    let effective_abi =
        detect_landlock_abi().context("Landlock is unavailable or disabled on this kernel")?;
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(effective_abi))
        .context("configuring Landlock FS deny-all")?;
    if effective_abi >= ABI::V4 {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(effective_abi))
            .context("configuring Landlock net deny-all")?;
    }
    if effective_abi >= ABI::V6 {
        ruleset = ruleset
            .scope(Scope::from_all(effective_abi))
            .context("configuring Landlock scope")?;
    }
    let status = ruleset
        .create()
        .context("creating Landlock ruleset")?
        .restrict_self()
        .context("applying Landlock restrict_self")?;
    ensure!(
        matches!(status.ruleset, RulesetStatus::FullyEnforced),
        "Landlock ruleset was not fully enforced: {:?}",
        status.ruleset
    );

    // 4. Seccomp-BPF syscall allowlist (applied last so setup syscalls succeed)
    let bpf = build_seccomp_bpf(profile)?;
    seccompiler::apply_filter(&bpf).context("installing seccomp-BPF filter")?;
    Ok(())
}

fn build_seccomp_bpf(profile: SandboxProfile) -> Result<BpfProgram> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    let allow = |map: &mut BTreeMap<i64, Vec<SeccompRule>>, nr: i64| {
        map.insert(nr, vec![]);
    };

    // Core stdio, memory, synchronization, time, signal, and exit syscalls
    let mut allowed = vec![
        sys::READ,
        sys::WRITE,
        sys::READV,
        sys::WRITEV,
        sys::PREAD64,
        sys::CLOSE,
        sys::FSTAT,
        sys::LSEEK,
        sys::BRK,
        sys::MUNMAP,
        sys::MREMAP,
        sys::MADVISE,
        sys::FUTEX,
        sys::GETRANDOM,
        sys::CLOCK_GETTIME,
        sys::CLOCK_GETRES,
        sys::NANOSLEEP,
        sys::CLOCK_NANOSLEEP,
        sys::SCHED_YIELD,
        sys::SCHED_GETAFFINITY,
        sys::GETPID,
        sys::GETTID,
        sys::GETUID,
        sys::GETEUID,
        sys::GETGID,
        sys::GETEGID,
        sys::GETCWD,
        sys::RT_SIGACTION,
        sys::RT_SIGPROCMASK,
        sys::RT_SIGRETURN,
        sys::SIGALTSTACK,
        sys::PPOLL,
        sys::SET_ROBUST_LIST,
        sys::RSEQ,
        sys::RESTART_SYSCALL,
        sys::EXIT,
        sys::EXIT_GROUP,
    ];
    #[cfg(target_arch = "x86_64")]
    allowed.push(sys::POLL);
    for nr in allowed {
        allow(&mut rules, nr);
    }

    // Restrict fcntl strictly to FD/status flag inspection/updates (block F_DUPFD, F_SETPIPE_SZ, F_SETOWN).
    let mut fcntl_rules = Vec::new();
    for cmd in [F_GETFD, F_SETFD, F_GETFL, F_SETFL] {
        fcntl_rules.push(SeccompRule::new(vec![SeccompCondition::new(
            1,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            cmd,
        )?])?);
    }
    rules.insert(sys::FCNTL, fcntl_rules);

    // Memory mapping/protection: block PROT_EXEC in non-JIT analysis/probe workers.
    if profile.allows_exec_pages() {
        allow(&mut rules, sys::MMAP);
        allow(&mut rules, sys::MPROTECT);
    } else {
        let no_exec = SeccompRule::new(vec![SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(PROT_EXEC_BIT),
            0,
        )?])?;
        rules.insert(sys::MMAP, vec![no_exec.clone()]);
        rules.insert(sys::MPROTECT, vec![no_exec]);
    }

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(EPERM),
        SeccompAction::Allow,
        target_arch()?,
    )?;
    filter.try_into().map_err(Into::into)
}
