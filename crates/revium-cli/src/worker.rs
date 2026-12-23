//! One request per process. The child receives bytes and a typed query,
//! never a project handle or path. This is crash containment, not a sandbox.
use crate::render::{self, Query};
use anyhow::{Context, Result, bail, ensure};
use revium_analysis::MAX_BYTES;
use std::{
    io::{self, Read, Write},
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const CHILD: &str = "--revium-reader-v1";
const MAX_QUERY: usize = 32 * 1024;
const MAX_REPLY: usize = 12 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(30);

fn read_capped(input: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= limit, "worker message exceeds budget");
    Ok(buf)
}

pub fn child() -> Result<bool> {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(CHILD)) {
        return Ok(false);
    }
    let mut input = io::stdin().lock();
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let size = u32::from_le_bytes(header) as usize;
    ensure!(size <= MAX_QUERY, "query too large");
    let mut body = vec![0; size];
    input.read_exact(&mut body)?;
    let query = serde_json::from_slice(&body)?;
    let bytes = read_capped(input, MAX_BYTES)?;
    render::render(query, &bytes, io::stdout().lock())?;
    Ok(true)
}

fn wait_for_worker(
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
    let mut child = Command::new(std::env::current_exe()?)
        .arg(flag)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().context("missing input pipe")?;
    let stdout = child.stdout.take().context("missing reply pipe")?;
    let stderr = child.stderr.take().context("missing diagnostic pipe")?;
    thread::scope(|scope| -> Result<_> {
        let sender = scope.spawn(move || -> io::Result<()> {
            stdin.write_all(&(args.len() as u32).to_le_bytes())?;
            stdin.write_all(args)?;
            stdin.write_all(bytes)
        });
        let reader = scope.spawn(move || read_capped(stdout, cap));
        let diagnostics = scope.spawn(move || read_capped(stderr, 8192));
        let status = wait_for_worker(&mut child, start, deadline, cancel)?;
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
                "worker pid={} input={}/{} reply={}/{} elapsed_ms={}",
                child.id(),
                bytes.len(),
                MAX_BYTES,
                result.len(),
                cap,
                start.elapsed().as_millis()
            );
        }
        ensure!(
            status.success(),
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
        let error = wait_for_worker(&mut child, Instant::now(), Duration::from_millis(100), None)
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
            let error = wait_for_worker(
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
