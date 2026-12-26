//! One request per process. The child receives bytes and a typed query,
//! never a project handle or path, and runs inside the OS sandbox configured
//! by `crate::sandbox` (fail closed by default).
use crate::{
    render::{self, Query},
    sandbox::{self, SandboxProfile, SandboxedChild, WorkerExit},
};
use anyhow::{Context, Result, bail, ensure};
use revium_analysis::MAX_BYTES;
use std::{
    io::{self, Read, Write},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const CHILD: &str = "--revium-reader-v1";
const CHILD_DEBUG: &str = "--revium-reader-debug-v1";
const CHILD_RANGED: &str = "--revium-reader-ranged-v1";
const CHILD_BATCH: &str = "--revium-reader-batch-v1";
const CHILD_RANGED_BATCH: &str = "--revium-reader-ranged-batch-v1";
const OP_READ_RANGE: u8 = 1;
const OP_FINAL_OUTPUT: u8 = 2;
const OP_GET_SHA256: u8 = 3;
const MAX_RANGED_CHUNK: usize = 32 * 1024 * 1024;
const MAX_RANGED_TOTAL: usize = 64 * 1024 * 1024;
const MAX_RANGED_REQUESTS: usize = 4096;
const MAX_SHA256_REQUESTS: usize = 4;
const MAX_QUERY: usize = 32 * 1024;
const MAX_REPLY: usize = 12 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(30);
const MAX_BATCH_QUERY: usize = 1024 * 1024;
const MAX_BATCH_REPLY: usize = 128 * 1024 * 1024;
const BATCH_DEADLINE: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy)]
pub(crate) struct WorkerLimits {
    pub(crate) max_query: usize,
    pub(crate) max_reply: usize,
    pub(crate) deadline: Duration,
}

impl WorkerLimits {
    pub(crate) fn batch(deadline: Duration) -> Self {
        Self {
            max_query: MAX_BATCH_QUERY,
            max_reply: MAX_BATCH_REPLY,
            deadline: deadline.min(BATCH_DEADLINE),
        }
    }
}

fn read_capped(input: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= limit, "worker message exceeds budget");
    Ok(buf)
}

struct PipeByteSource {
    total_len: u64,
    io: std::sync::Mutex<(io::Stdin, io::Stdout)>,
}

impl revium_core::ByteSource for PipeByteSource {
    fn len(&self) -> u64 {
        self.total_len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.total_len || buf.is_empty() {
            return Ok(0);
        }
        let want = ((self.total_len - offset) as usize)
            .min(buf.len())
            .min(MAX_RANGED_CHUNK);
        let mut guard = self
            .io
            .lock()
            .map_err(|_| io::Error::other("pipe source mutex poisoned"))?;
        let (stdin, stdout) = &mut *guard;
        let mut req = [0u8; 13];
        req[0] = OP_READ_RANGE;
        req[1..9].copy_from_slice(&offset.to_le_bytes());
        req[9..13].copy_from_slice(&(want as u32).to_le_bytes());
        stdout.write_all(&req)?;
        stdout.flush()?;

        let mut hdr = [0u8; 5];
        stdin.read_exact(&mut hdr)?;
        let status = hdr[0];
        let resp_len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if status != 0 || resp_len > want {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "parent rejected bounded range read",
            ));
        }
        stdin.read_exact(&mut buf[..resp_len])?;
        Ok(resp_len)
    }

    fn precomputed_sha256(&self) -> io::Result<Option<String>> {
        let mut guard = self
            .io
            .lock()
            .map_err(|_| io::Error::other("pipe source mutex poisoned"))?;
        let (stdin, stdout) = &mut *guard;
        stdout.write_all(&[OP_GET_SHA256])?;
        stdout.flush()?;

        let mut hdr = [0u8; 5];
        stdin.read_exact(&mut hdr)?;
        let status = hdr[0];
        let resp_len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if status != 0 || resp_len != 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "parent rejected streaming sha256 request",
            ));
        }
        let mut raw = [0u8; 64];
        stdin.read_exact(&mut raw)?;
        let hex = String::from_utf8(raw.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid sha256 utf8"))?;
        Ok(Some(hex))
    }
}

fn profile_for_flag(flag: &str) -> SandboxProfile {
    match flag {
        CHILD_DEBUG => SandboxProfile::Debug,
        CHILD_RANGED => SandboxProfile::Ranged,
        CHILD_BATCH | CHILD_RANGED_BATCH => SandboxProfile::Batch,
        "--revium-component-v1" => SandboxProfile::Component,
        _ => SandboxProfile::Analysis,
    }
}

pub fn child() -> Result<bool> {
    let arg1 = std::env::args_os().nth(1);
    let is_plain = arg1.as_deref() == Some(std::ffi::OsStr::new(CHILD));
    let is_debug = arg1.as_deref() == Some(std::ffi::OsStr::new(CHILD_DEBUG));
    let is_ranged = arg1.as_deref() == Some(std::ffi::OsStr::new(CHILD_RANGED));
    let is_batch = arg1.as_deref() == Some(std::ffi::OsStr::new(CHILD_BATCH));
    let is_ranged_batch = arg1.as_deref() == Some(std::ffi::OsStr::new(CHILD_RANGED_BATCH));
    if !is_plain && !is_debug && !is_ranged && !is_batch && !is_ranged_batch {
        return Ok(false);
    }
    let profile = if is_batch || is_ranged_batch {
        SandboxProfile::Batch
    } else if is_debug {
        SandboxProfile::Debug
    } else if is_ranged {
        SandboxProfile::Ranged
    } else {
        SandboxProfile::Analysis
    };
    sandbox::apply_child_sandbox_if_required(profile)?;
    if is_ranged || is_ranged_batch {
        let query_cap = if is_ranged_batch {
            MAX_BATCH_QUERY
        } else {
            MAX_QUERY
        };
        let reply_cap = if is_ranged_batch {
            MAX_BATCH_REPLY
        } else {
            MAX_REPLY
        };
        let mut stdin = io::stdin();
        let mut hdr = [0u8; 4];
        stdin.read_exact(&mut hdr)?;
        let qsize = u32::from_le_bytes(hdr) as usize;
        ensure!(qsize <= query_cap, "query too large");
        let mut qbody = vec![0u8; qsize];
        stdin.read_exact(&mut qbody)?;

        let mut len_buf = [0u8; 8];
        stdin.read_exact(&mut len_buf)?;
        let total_len = u64::from_le_bytes(len_buf);
        ensure!(
            (1..=revium_core::MAX_LARGE_FILE).contains(&total_len),
            "ranged input exceeds ceiling"
        );

        let mut dbg_hdr = [0u8; 4];
        stdin.read_exact(&mut dbg_hdr)?;
        let dbg_len = u32::from_le_bytes(dbg_hdr) as usize;
        ensure!(dbg_len <= MAX_BYTES, "debug input budget exceeded");
        let debug_bytes = if dbg_len > 0 {
            let mut dbuf = vec![0u8; dbg_len];
            stdin.read_exact(&mut dbuf)?;
            Some(dbuf)
        } else {
            None
        };

        let pipe_source = PipeByteSource {
            total_len,
            io: std::sync::Mutex::new((stdin, io::stdout())),
        };
        let mut result = Vec::new();
        if is_ranged_batch {
            let req: crate::batch::BatchWorkerRequest = serde_json::from_slice(&qbody)?;
            render::render_batch_source(&req, &pipe_source, &mut result)?;
        } else {
            let query: Option<Query> = serde_json::from_slice(&qbody)?;
            render::render_source(query, &pipe_source, debug_bytes.as_deref(), &mut result)?;
        }
        ensure!(result.len() <= reply_cap, "worker reply exceeds budget");

        let mut guard = pipe_source
            .io
            .lock()
            .map_err(|_| anyhow::anyhow!("pipe source mutex poisoned"))?;
        let (_, stdout) = &mut *guard;
        stdout.write_all(&[OP_FINAL_OUTPUT])?;
        stdout.write_all(&(result.len() as u32).to_le_bytes())?;
        stdout.write_all(&result)?;
        stdout.flush()?;
        return Ok(true);
    }
    let mut input = io::stdin().lock();
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let size = u32::from_le_bytes(header) as usize;
    let query_cap = if is_batch { MAX_BATCH_QUERY } else { MAX_QUERY };
    ensure!(size <= query_cap, "query too large");
    let mut body = vec![0; size];
    input.read_exact(&mut body)?;
    if is_batch {
        let req: crate::batch::BatchWorkerRequest = serde_json::from_slice(&body)?;
        let bytes = read_capped(input, MAX_BYTES)?;
        render::render_batch(&req, &bytes, io::stdout().lock())?;
    } else if is_debug {
        let query = serde_json::from_slice(&body)?;
        let mut main_hdr = [0; 4];
        input.read_exact(&mut main_hdr)?;
        let main_len = u32::from_le_bytes(main_hdr) as usize;
        ensure!(main_len <= MAX_BYTES, "main input budget exceeded");
        let mut main_bytes = vec![0; main_len];
        input.read_exact(&mut main_bytes)?;
        let debug_bytes = read_capped(input, MAX_BYTES)?;
        render::render_with_debug(query, &main_bytes, Some(&debug_bytes), io::stdout().lock())?;
    } else {
        let query = serde_json::from_slice(&body)?;
        let bytes = read_capped(input, MAX_BYTES)?;
        render::render(query, &bytes, io::stdout().lock())?;
    }
    Ok(true)
}

fn wait_for_sandboxed(
    child: &mut SandboxedChild,
    start: Instant,
    deadline: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<WorkerExit> {
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            let _ = child.kill_tree();
            child.wait().context("reaping cancelled worker")?;
            bail!("analysis cancelled");
        }
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if start.elapsed() < deadline => thread::sleep(Duration::from_millis(3)),
            other => {
                let _ = child.kill_tree();
                child.wait().context("reaping failed worker")?;
                other?;
                bail!("worker timeout. No result was published");
            }
        }
    }
}

#[cfg(feature = "desktop")]
pub fn run_cancellable(
    bytes: &[u8],
    query: Option<Query>,
    stats: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    run_inner(bytes, query, stats, cancel)
}

pub fn run(bytes: &[u8], query: Option<Query>, stats: bool) -> Result<Vec<u8>> {
    run_inner(bytes, query, stats, None)
}

pub fn run_source(
    source: &dyn revium_core::ByteSource,
    query: Option<Query>,
    stats: bool,
) -> Result<Vec<u8>> {
    run_source_with_debug(source, None, query, stats)
}

pub fn run_source_with_debug(
    source: &dyn revium_core::ByteSource,
    debug_bytes: Option<&[u8]>,
    query: Option<Query>,
    stats: bool,
) -> Result<Vec<u8>> {
    let total = source.len();
    ensure!(
        (1..=revium_core::MAX_LARGE_FILE).contains(&total),
        "input budget exceeded"
    );
    if total <= MAX_BYTES as u64 {
        if let Some(slice) = source.as_slice() {
            return run_with_debug(slice, debug_bytes, query, stats);
        }
        let buf = source.read_range(0, total as usize, MAX_BYTES)?;
        return run_with_debug(&buf, debug_bytes, query, stats);
    }
    if let Some(dbg) = debug_bytes {
        ensure!(dbg.len() <= MAX_BYTES, "debug input budget exceeded");
    }
    let args = serde_json::to_vec(&query)?;
    ensure!(args.len() <= MAX_QUERY, "query too large");
    invoke_ranged(
        CHILD_RANGED,
        source,
        debug_bytes,
        &args,
        stats,
        DEADLINE,
        MAX_REPLY,
    )
}

pub(crate) fn run_batch_source(
    source: &dyn revium_core::ByteSource,
    req: &crate::batch::BatchWorkerRequest,
    limits: WorkerLimits,
    stats: bool,
) -> Result<Vec<u8>> {
    let total = source.len();
    ensure!(
        (1..=revium_core::MAX_LARGE_FILE).contains(&total),
        "input budget exceeded"
    );
    let args = serde_json::to_vec(req)?;
    ensure!(args.len() <= limits.max_query, "query too large");
    if total <= MAX_BYTES as u64 {
        if let Some(slice) = source.as_slice() {
            return invoke_cancellable(
                CHILD_BATCH,
                &args,
                slice,
                stats,
                limits.deadline,
                limits.max_reply,
                None,
            );
        }
        let buf = source.read_range(0, total as usize, MAX_BYTES)?;
        return invoke_cancellable(
            CHILD_BATCH,
            &args,
            &buf,
            stats,
            limits.deadline,
            limits.max_reply,
            None,
        );
    }
    invoke_ranged(
        CHILD_RANGED_BATCH,
        source,
        None,
        &args,
        stats,
        limits.deadline,
        limits.max_reply,
    )
}

fn invoke_ranged(
    flag: &str,
    source: &dyn revium_core::ByteSource,
    debug_bytes: Option<&[u8]>,
    args: &[u8],
    stats: bool,
    deadline: Duration,
    max_reply: usize,
) -> Result<Vec<u8>> {
    use std::sync::{Arc, Condvar, Mutex};

    let start = Instant::now();
    let mut child = sandbox::spawn_worker(flag, profile_for_flag(flag))?;
    let child_pid = child.id();
    let sandbox_tag = child.mode_tag();
    let (mut stdin, mut stdout, stderr) = child.take_stdio()?;
    let worker_startup_ms = start.elapsed().as_millis() as u64;

    struct WatchdogState {
        child: Option<SandboxedChild>,
        done: bool,
        killed: bool,
    }
    let child_slot = Arc::new((
        Mutex::new(WatchdogState {
            child: Some(child),
            done: false,
            killed: false,
        }),
        Condvar::new(),
    ));

    let mut transferred: usize = 0;
    let mut requests: usize = 0;
    let mut sha256_calls: usize = 0;
    let mut cached_sha: Option<String> = None;

    let outcome = thread::scope(|scope| -> Result<Vec<u8>> {
        // Hard deadline watchdog: kills child even if parent is blocked on pipe I/O.
        let wd_slot = Arc::clone(&child_slot);
        let watchdog = scope.spawn(move || {
            let (lock, cv) = &*wd_slot;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if guard.done {
                    return;
                }
                let Some(remaining) = deadline.checked_sub(start.elapsed()) else {
                    if let Some(ref mut ch) = guard.child {
                        let _ = ch.kill_tree();
                        guard.killed = true;
                    }
                    return;
                };
                let (next, _) = cv
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next;
            }
        });

        let diagnostics = scope.spawn(move || read_capped(stderr, 8192));

        let mut loop_err: Option<anyhow::Error> = None;
        let mut final_output: Option<Vec<u8>> = None;

        let send_init = (|| -> io::Result<()> {
            stdin.write_all(&(args.len() as u32).to_le_bytes())?;
            stdin.write_all(args)?;
            stdin.write_all(&source.len().to_le_bytes())?;
            if let Some(dbg) = debug_bytes {
                stdin.write_all(&(dbg.len() as u32).to_le_bytes())?;
                stdin.write_all(dbg)?;
            } else {
                stdin.write_all(&0u32.to_le_bytes())?;
            }
            stdin.flush()
        })();
        if let Err(e) = send_init {
            loop_err = Some(e.into());
        }

        if loop_err.is_none() {
            loop {
                if start.elapsed() >= deadline {
                    loop_err = Some(anyhow::anyhow!("worker timeout. No result was published"));
                    break;
                }
                let mut tag = [0u8; 1];
                match stdout.read_exact(&mut tag) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(e) => {
                        loop_err = Some(e.into());
                        break;
                    }
                }
                match tag[0] {
                    OP_READ_RANGE => {
                        requests += 1;
                        if requests > MAX_RANGED_REQUESTS {
                            loop_err = Some(anyhow::anyhow!("ranged worker request cap exceeded"));
                            break;
                        }
                        let mut req = [0u8; 12];
                        if let Err(e) = stdout.read_exact(&mut req) {
                            loop_err = Some(e.into());
                            break;
                        }
                        let offset = u64::from_le_bytes(req[0..8].try_into().unwrap());
                        let len = u32::from_le_bytes(req[8..12].try_into().unwrap()) as usize;
                        let allowed = len > 0
                            && len <= MAX_RANGED_CHUNK
                            && transferred
                                .checked_add(len)
                                .is_some_and(|t| t <= MAX_RANGED_TOTAL);
                        if !allowed {
                            let _ = stdin.write_all(&[1u8, 0, 0, 0, 0]);
                            let _ = stdin.flush();
                            loop_err = Some(anyhow::anyhow!("ranged worker read exceeded budget"));
                            break;
                        }
                        match source.read_range(offset, len, MAX_RANGED_CHUNK) {
                            Ok(chunk) => {
                                transferred += chunk.len();
                                if let Err(e) = (|| -> io::Result<()> {
                                    stdin.write_all(&[0u8])?;
                                    stdin.write_all(&(chunk.len() as u32).to_le_bytes())?;
                                    stdin.write_all(&chunk)?;
                                    stdin.flush()
                                })() {
                                    loop_err = Some(e.into());
                                    break;
                                }
                            }
                            Err(_) => {
                                let _ = stdin.write_all(&[1u8, 0, 0, 0, 0]);
                                let _ = stdin.flush();
                                break;
                            }
                        }
                    }
                    OP_GET_SHA256 => {
                        sha256_calls += 1;
                        if sha256_calls > MAX_SHA256_REQUESTS {
                            loop_err = Some(anyhow::anyhow!("ranged worker sha256 cap exceeded"));
                            break;
                        }
                        let digest = match &cached_sha {
                            Some(hex) => Ok(hex.clone()),
                            None => {
                                let res = revium_analysis::stream_sha256(
                                    source,
                                    revium_core::MAX_LARGE_FILE,
                                );
                                if let Ok(ref hex) = res {
                                    cached_sha = Some(hex.clone());
                                }
                                res
                            }
                        };
                        match digest {
                            Ok(hex) => {
                                let raw = hex.as_bytes();
                                if let Err(e) = (|| -> io::Result<()> {
                                    stdin.write_all(&[0u8])?;
                                    stdin.write_all(&(raw.len() as u32).to_le_bytes())?;
                                    stdin.write_all(raw)?;
                                    stdin.flush()
                                })() {
                                    loop_err = Some(e.into());
                                    break;
                                }
                            }
                            Err(_) => {
                                let _ = stdin.write_all(&[1u8, 0, 0, 0, 0]);
                                let _ = stdin.flush();
                                break;
                            }
                        }
                    }
                    OP_FINAL_OUTPUT => {
                        let mut len_buf = [0u8; 4];
                        if let Err(e) = stdout.read_exact(&mut len_buf) {
                            loop_err = Some(e.into());
                            break;
                        }
                        let out_len = u32::from_le_bytes(len_buf) as usize;
                        if out_len > max_reply {
                            loop_err = Some(anyhow::anyhow!("worker reply exceeds budget"));
                            break;
                        }
                        let mut out = vec![0u8; out_len];
                        if let Err(e) = stdout.read_exact(&mut out) {
                            loop_err = Some(e.into());
                            break;
                        }
                        final_output = Some(out);
                        break;
                    }
                    other => {
                        loop_err = Some(anyhow::anyhow!(
                            "unexpected ranged worker frame tag {other}"
                        ));
                        break;
                    }
                }
            }
        }

        drop(stdin);
        drop(stdout);

        // Always kill on protocol error and reap child BEFORE joining diagnostics/watchdog.
        let (status, timed_out) = {
            let (lock, cv) = &*child_slot;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut ch = guard.child.take().expect("child present");
            let was_killed_by_wd = guard.killed;
            guard.done = true;
            cv.notify_all();
            drop(guard);

            let st = if loop_err.is_some() || was_killed_by_wd {
                let _ = ch.kill_tree();
                ch.wait().context("reaping ranged worker")?
            } else {
                wait_for_sandboxed(&mut ch, start, deadline, None)?
            };
            (st, was_killed_by_wd)
        };
        let _ = watchdog.join();
        let error = diagnostics
            .join()
            .map_err(|_| anyhow::anyhow!("diagnostic reader failed"))??;

        if stats {
            eprintln!(
                "worker pid={} mode=ranged sandbox={} worker_startup_ms={} input={}/{} transferred={}/{} requests={} reply={}/{} elapsed_ms={}",
                child_pid,
                sandbox_tag,
                worker_startup_ms,
                source.len(),
                revium_core::MAX_LARGE_FILE,
                transferred,
                MAX_RANGED_TOTAL,
                requests,
                final_output.as_ref().map_or(0, Vec::len),
                max_reply,
                start.elapsed().as_millis()
            );
        }
        if timed_out {
            bail!("worker timeout. No result was published");
        }
        if let Some(e) = loop_err {
            return Err(e);
        }
        ensure!(
            status.success,
            "analysis worker stopped ({status}): {}",
            String::from_utf8_lossy(&error).trim().escape_debug()
        );
        final_output.context("ranged worker exited without output")
    })?;
    Ok(outcome)
}

pub fn run_with_debug(
    bytes: &[u8],
    debug_bytes: Option<&[u8]>,
    query: Option<Query>,
    stats: bool,
) -> Result<Vec<u8>> {
    let Some(dbg) = debug_bytes else {
        return run(bytes, query, stats);
    };
    ensure!(bytes.len() <= MAX_BYTES, "input budget exceeded");
    ensure!(dbg.len() <= MAX_BYTES, "debug input budget exceeded");
    let args = serde_json::to_vec(&query)?;
    ensure!(args.len() <= MAX_QUERY, "query too large");
    let mut payload = Vec::with_capacity(4 + bytes.len() + dbg.len());
    payload.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    payload.extend_from_slice(bytes);
    payload.extend_from_slice(dbg);
    invoke_cancellable(
        CHILD_DEBUG,
        &args,
        &payload,
        stats,
        DEADLINE,
        MAX_REPLY,
        None,
    )
}

fn run_inner(
    bytes: &[u8],
    query: Option<Query>,
    stats: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    ensure!(bytes.len() <= MAX_BYTES, "input budget exceeded");
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        bail!("analysis cancelled");
    }
    let args = serde_json::to_vec(&query)?;
    ensure!(args.len() <= MAX_QUERY, "query too large");
    invoke_cancellable(CHILD, &args, bytes, stats, DEADLINE, MAX_REPLY, cancel)
}

#[cfg(feature = "extensions")]
pub(crate) fn invoke(
    flag: &str,
    args: &[u8],
    bytes: &[u8],
    stats: bool,
    deadline: Duration,
    cap: usize,
) -> Result<Vec<u8>> {
    invoke_cancellable(flag, args, bytes, stats, deadline, cap, None)
}

fn invoke_cancellable(
    flag: &str,
    args: &[u8],
    bytes: &[u8],
    stats: bool,
    deadline: Duration,
    cap: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    let start = Instant::now();
    let mut child = sandbox::spawn_worker(flag, profile_for_flag(flag))?;
    let child_pid = child.id();
    let sandbox_tag = child.mode_tag();
    let (mut stdin, stdout, stderr) = child.take_stdio()?;
    let worker_startup_ms = start.elapsed().as_millis() as u64;
    thread::scope(|scope| -> Result<_> {
        let sender = scope.spawn(move || -> io::Result<()> {
            stdin.write_all(&(args.len() as u32).to_le_bytes())?;
            stdin.write_all(args)?;
            stdin.write_all(bytes)
        });
        let reader = scope.spawn(move || read_capped(stdout, cap));
        let diagnostics = scope.spawn(move || read_capped(stderr, 8192));
        let status = wait_for_sandboxed(&mut child, start, deadline, cancel)?;
        let error = diagnostics
            .join()
            .map_err(|_| anyhow::anyhow!("diagnostic reader failed"))??;
        let result = reader
            .join()
            .map_err(|_| anyhow::anyhow!("reply reader failed"))??;
        let sent = sender
            .join()
            .map_err(|_| anyhow::anyhow!("request writer failed"))?;
        if stats {
            eprintln!(
                "worker pid={} sandbox={} worker_startup_ms={} input={}/{} reply={}/{} elapsed_ms={}",
                child_pid,
                sandbox_tag,
                worker_startup_ms,
                bytes.len(),
                MAX_BYTES,
                result.len(),
                cap,
                start.elapsed().as_millis()
            );
        }
        ensure!(
            status.success,
            "analysis worker stopped ({status}): {}",
            String::from_utf8_lossy(&error).trim().escape_debug()
        );
        sent?;
        Ok(result)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, ExitStatus, Stdio};

    fn wait_for_test_child(
        child: &mut Child,
        start: Instant,
        deadline: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<ExitStatus> {
        loop {
            if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                let _ = child.kill();
                child.wait().context("reaping cancelled worker")?;
                bail!("analysis cancelled");
            }
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) if start.elapsed() < deadline => thread::sleep(Duration::from_millis(3)),
                other => {
                    let _ = child.kill();
                    child.wait().context("reaping failed worker")?;
                    other?;
                    bail!("worker timeout. No result was published");
                }
            }
        }
    }

    #[test]
    fn capped_channels_never_return_an_incomplete_result() {
        assert!(read_capped(&b"abcd"[..], 3).is_err());
        assert_eq!(read_capped(&b"abcd"[..], 4).unwrap(), b"abcd");
    }

    #[test]
    fn overdue_reader_is_terminated_and_reaped() {
        const FLAG: &str = "REVIUM_TEST_WAIT";
        if std::env::var_os(FLAG).is_some() {
            thread::sleep(Duration::from_secs(10));
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "worker::tests::overdue_reader_is_terminated_and_reaped",
            ])
            .env(FLAG, "1")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let error =
            wait_for_test_child(&mut child, Instant::now(), Duration::from_millis(100), None)
                .unwrap_err();
        assert!(error.to_string().contains("timeout"));
        assert!(!child.try_wait().unwrap().unwrap().success());
    }

    #[test]
    fn cancelled_reader_is_terminated_and_reaped_within_100ms() {
        const FLAG: &str = "REVIUM_TEST_CANCEL_WAIT";
        if std::env::var_os(FLAG).is_some() {
            thread::sleep(Duration::from_secs(10));
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "worker::tests::cancelled_reader_is_terminated_and_reaped_within_100ms",
            ])
            .env(FLAG, "1")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        thread::scope(|s| {
            s.spawn(|| {
                thread::sleep(Duration::from_millis(15));
                cancel.store(true, Ordering::Release);
            });
            let error = wait_for_test_child(
                &mut child,
                Instant::now(),
                Duration::from_secs(5),
                Some(&cancel),
            )
            .unwrap_err();
            assert!(error.to_string().contains("cancelled"));
        });
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "cancellation ack exceeded 100ms: {:?}",
            start.elapsed()
        );
        assert!(!child.try_wait().unwrap().unwrap().success());
    }
}
