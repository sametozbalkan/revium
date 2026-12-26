//! Windows worker isolation via `win-custody` (`unsafe_code = "forbid"`).
//!
//! Combines:
//! - Zero-capability AppContainer (`Revium.Worker.v1`)
//! - Explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (anonymous stdio pipes only)
//! - Job Object (`KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION`,
//!   `ACTIVE_PROCESS=1`, commit memory & user-mode CPU time limits)
//! - `env_clear` + staged read-execute binary & empty read-execute `cwd`

use super::{ARG_SANDBOX_ENFORCED, ChildIo, SandboxProfile, WorkerExit};
use anyhow::{Context, Result, bail, ensure};
use revium_core::ByteSource;
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use win_custody::{
    AppContainerAccess, AppContainerProfile, Job, JobLimits, Launch, Process, WaitOutcome,
    anonymous_pipe,
};

const PROFILE_NAME: &str = "Revium.Worker.v1";
const PROFILE_DISPLAY: &str = "Revium Analysis Worker";
const PROFILE_DESC: &str = "Isolated passive analysis worker for Revium";
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct StagedRuntime {
    exe_path: PathBuf,
    cwd_path: PathBuf,
}

static STAGED: OnceLock<StagedRuntime> = OnceLock::new();
static PROFILE: OnceLock<AppContainerProfile> = OnceLock::new();

pub(super) struct PlatformChild {
    process: Process,
    job: Job,
}

impl PlatformChild {
    pub(super) fn try_wait(&mut self) -> io::Result<Option<WorkerExit>> {
        match self.process.wait(Some(Duration::ZERO))? {
            WaitOutcome::TimedOut => Ok(None),
            WaitOutcome::Signaled | WaitOutcome::Abandoned => {
                let code = self.process.exit_code()?.unwrap_or(1);
                Ok(Some(format_exit(code)))
            }
        }
    }

    pub(super) fn kill_tree(&mut self) -> io::Result<()> {
        self.job.terminate(1)
    }

    pub(super) fn wait(&mut self) -> io::Result<WorkerExit> {
        let _ = self.process.wait(None)?;
        let code = self.process.exit_code()?.unwrap_or(1);
        Ok(format_exit(code))
    }
}

fn format_exit(code: u32) -> WorkerExit {
    WorkerExit {
        success: code == 0,
        description: if code == 0 {
            "exit code: 0".into()
        } else {
            format!("exit code: {code:#x}")
        },
    }
}

pub(super) fn is_supported() -> bool {
    true
}

pub(super) fn active_mechanisms() -> Vec<String> {
    vec![
        "windows_appcontainer".into(),
        "windows_job_object".into(),
        "windows_handle_list".into(),
        "env_clear".into(),
        "neutral_cwd".into(),
    ]
}

fn get_profile() -> Result<&'static AppContainerProfile> {
    if let Some(p) = PROFILE.get() {
        return Ok(p);
    }
    let mut last_err = None;
    for attempt in 0..25u32 {
        match AppContainerProfile::create_or_open(PROFILE_NAME, PROFILE_DISPLAY, PROFILE_DESC) {
            Ok(profile) => {
                let _ = PROFILE.set(profile);
                return Ok(PROFILE.get().expect("profile initialized"));
            }
            Err(e) => {
                last_err = Some(e);
                let delay = Duration::from_millis(20 + u64::from((attempt * 13) % 80));
                std::thread::sleep(delay);
            }
        }
    }
    Err(anyhow::Error::from(last_err.expect("at least one attempt")))
        .context("creating/opening Revium AppContainer profile")
}

struct FileSliceSource<'a>(&'a File, u64);

impl ByteSource for FileSliceSource<'_> {
    fn len(&self) -> u64 {
        self.1
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::windows::fs::FileExt;
        self.0.seek_read(buf, offset)
    }
}

fn verify_not_reparse(path: &Path, expect_dir: bool) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspecting staging path {}", path.display()))?;
    ensure!(
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "refusing reparse point in sandbox staging path: {}",
        path.display()
    );
    if expect_dir {
        ensure!(
            meta.is_dir(),
            "expected directory in sandbox staging path: {}",
            path.display()
        );
    } else {
        ensure!(
            meta.is_file(),
            "expected regular file in sandbox staging path: {}",
            path.display()
        );
    }
    Ok(())
}

fn hash_file_sha256(path: &Path) -> Result<String> {
    let file =
        File::open(path).with_context(|| format!("opening {} for SHA-256", path.display()))?;
    let len = file.metadata()?.len();
    revium_analysis::stream_sha256(&FileSliceSource(&file, len), 512 * 1024 * 1024)
        .with_context(|| format!("hashing {}", path.display()))
}

fn ensure_access_with_retry(
    profile: &AppContainerProfile,
    path: &Path,
    access: AppContainerAccess,
) -> Result<()> {
    let mut last_err = None;
    for attempt in 0..10u32 {
        match profile.ensure_path_access(path, access) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(15 + u64::from((attempt * 7) % 30)));
            }
        }
    }
    Err(anyhow::Error::from(last_err.expect("at least one attempt")))
        .with_context(|| format!("granting AppContainer RX on {}", path.display()))
}

fn get_staged_runtime(profile: &AppContainerProfile) -> Result<&'static StagedRuntime> {
    if let Some(s) = STAGED.get() {
        return Ok(s);
    }
    // Fail closed if LOCALAPPDATA is unset, empty, or relative (never fall back
    // to relative paths or shared world-writable temp directories).
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .context("LOCALAPPDATA must be set to an absolute path for Windows AppContainer staging")?;

    let current = std::env::current_exe().context("locating current executable")?;
    let expected_hash = hash_file_sha256(&current)?;
    ensure!(
        expected_hash.len() == 64 && expected_hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid executable SHA-256 digest"
    );

    let revium_dir = local_app_data.join("Revium");
    let sandbox_bin_dir = revium_dir.join("sandbox-bin");
    let staged_dir = sandbox_bin_dir.join(&expected_hash);
    let staged_cwd = staged_dir.join("cwd");
    let staged_exe = staged_dir.join("revium.exe");

    for dir in [&revium_dir, &sandbox_bin_dir, &staged_dir, &staged_cwd] {
        if let Err(e) = std::fs::create_dir(dir)
            && e.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e).with_context(|| format!("creating staging dir {}", dir.display()));
        }
        verify_not_reparse(dir, true)?;
    }

    ensure!(
        std::fs::read_dir(&staged_cwd)
            .context("reading staged cwd directory")?
            .next()
            .is_none(),
        "staged sandbox cwd directory must be empty: {}",
        staged_cwd.display()
    );

    stage_executable(&current, &expected_hash, &staged_exe)?;
    verify_not_reparse(&staged_exe, false)?;

    // Grant ONLY ReadExecute (never ReadWrite) to the staged directory, exe, and empty cwd.
    ensure_access_with_retry(profile, &staged_dir, AppContainerAccess::ReadExecute)?;
    ensure_access_with_retry(profile, &staged_exe, AppContainerAccess::ReadExecute)?;
    ensure_access_with_retry(profile, &staged_cwd, AppContainerAccess::ReadExecute)?;

    let _ = STAGED.set(StagedRuntime {
        exe_path: staged_exe,
        cwd_path: staged_cwd,
    });
    Ok(STAGED.get().expect("staged runtime initialized"))
}

fn verify_staged_exe(dst: &Path, expected_hash: &str) -> Result<bool> {
    if !dst.exists() {
        return Ok(false);
    }
    verify_not_reparse(dst, false)?;
    let actual_hash = hash_file_sha256(dst)?;
    if actual_hash.eq_ignore_ascii_case(expected_hash) {
        Ok(true)
    } else {
        bail!(
            "staged sandbox executable digest mismatch at {}: expected {expected_hash}, got {actual_hash}",
            dst.display()
        )
    }
}

fn stage_executable(src: &Path, expected_hash: &str, dst: &Path) -> Result<()> {
    if verify_staged_exe(dst, expected_hash)? {
        return Ok(());
    }
    let parent = dst.parent().context("staged exe missing parent")?;
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!("revium.{pid}.{nanos}.{seq}.tmp"));

    let mut reader = File::open(src).context("opening current executable for copy")?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .context("creating exclusive temporary staged executable")?;
    let copy_res = io::copy(&mut reader, &mut writer).and_then(|_| writer.sync_all());
    drop(writer);
    if let Err(e) = copy_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).context("copying executable to sandbox staging dir");
    }

    match std::fs::rename(&tmp, dst) {
        Ok(()) => {
            if !verify_staged_exe(dst, expected_hash)? {
                bail!("staged executable missing immediately after rename");
            }
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            match verify_staged_exe(dst, expected_hash) {
                Ok(true) => Ok(()),
                Ok(false) => Err(e).context("finalizing staged sandbox executable"),
                Err(hash_err) => Err(hash_err),
            }
        }
    }
}

pub(super) fn spawn_enforced(
    flag: &str,
    profile_kind: SandboxProfile,
) -> Result<(PlatformChild, ChildIo, u32)> {
    let profile = get_profile()?;
    let runtime = get_staged_runtime(profile)?;

    let mem_bytes = profile_kind.windows_commit_limit_bytes();
    let limits = JobLimits::new()
        .kill_on_close(true)
        .die_on_unhandled_exception(true)
        .active_processes(1)
        .process_memory(mem_bytes)
        .job_memory(mem_bytes)
        .job_user_time(profile_kind.cpu_time_limit());
    let job = Job::create(&limits).context("creating worker Job Object")?;

    let (stdin_read, stdin_write) = anonymous_pipe().context("creating worker stdin pipe")?;
    let (stdout_read, stdout_write) = anonymous_pipe().context("creating worker stdout pipe")?;
    let (stderr_read, stderr_write) = anonymous_pipe().context("creating worker stderr pipe")?;

    let mut launch = Launch::new(&runtime.exe_path);
    launch.arg(flag).arg(ARG_SANDBOX_ENFORCED).env_clear();
    // Windows CreateProcessW with PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
    // fails with ERROR_ENVVAR_NOT_FOUND (203) when `LOCALAPPDATA` is absent from
    // the child environment block. Pass only the minimal neutral staged path
    // (or system LOCALAPPDATA if Windows requires the real path) — never PATH,
    // USERPROFILE, USERNAME, HOME, TEMP, APPDATA, or caller secrets.
    launch.env("LOCALAPPDATA", &runtime.cwd_path);
    let process = launch
        .current_dir(&runtime.cwd_path)
        .stdin(&stdin_read)
        .stdout(&stdout_write)
        .stderr(&stderr_write)
        .app_container(profile)
        .spawn_in_job(&job)
        .context("spawning worker inside AppContainer and Job Object")?;

    // Drop child ends immediately in parent so EOF propagates cleanly.
    drop(stdin_read);
    drop(stdout_write);
    drop(stderr_write);

    let pid = process.pid().unwrap_or(0);
    let io = ChildIo {
        stdin: Some(File::from(stdin_write)),
        stdout: Some(File::from(stdout_read)),
        stderr: Some(File::from(stderr_read)),
    };
    Ok((PlatformChild { process, job }, io, pid))
}

pub(super) fn apply_child(_profile: SandboxProfile) -> Result<()> {
    // Parent already created this process inside an AppContainer + Job Object
    // with PROC_THREAD_ATTRIBUTE_HANDLE_LIST, env_clear, and read-execute cwd.
    Ok(())
}
