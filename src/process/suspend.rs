//! Briefly suspend every thread of a process so a code patch lands atomically.
//!
//! Uses `PTRACE_SEIZE` + `PTRACE_INTERRUPT`, which stop threads individually
//! without the group `SIGSTOP` that deadlocks DXVK/wineserver. The guard resumes
//! and detaches all threads on drop, including on error or panic.

use anyhow::Result;

/// Holds seized threads stopped; resumes and detaches them on drop.
pub struct ThreadSuspender {
    tids: Vec<i32>,
}

impl ThreadSuspender {
    /// Seize and interrupt every thread of `pid`, waiting until all are stopped.
    pub fn suspend(pid: u32) -> Result<Self> {
        suspend_impl(pid)
    }
}

#[cfg(target_os = "linux")]
fn suspend_impl(pid: u32) -> Result<ThreadSuspender> {
    use nix::sys::ptrace;
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use nix::unistd::Pid;
    use std::time::{Duration, Instant};

    let tids = read_tids(pid)?;
    let mut seized: Vec<i32> = Vec::new();
    for tid in tids {
        let p = Pid::from_raw(tid);
        if ptrace::seize(p, ptrace::Options::empty()).is_err() {
            continue;
        }
        seized.push(tid);
        let _ = ptrace::interrupt(p);
    }

    // Wait for each seized thread to reach a ptrace-stop. A thread that will not
    // stop (e.g. uninterruptible sleep) is detached so the caller never hangs.
    for tid in &seized {
        let p = Pid::from_raw(*tid);
        let deadline = Instant::now() + Duration::from_secs(2);
        while let Ok(WaitStatus::StillAlive) = waitpid(p, Some(WaitPidFlag::WNOHANG)) {
            if Instant::now() >= deadline {
                let _ = ptrace::detach(p, None);
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    Ok(ThreadSuspender { tids: seized })
}

#[cfg(target_os = "linux")]
impl Drop for ThreadSuspender {
    fn drop(&mut self) {
        use nix::sys::ptrace;
        use nix::unistd::Pid;
        for tid in &self.tids {
            let p = Pid::from_raw(*tid);
            let _ = ptrace::cont(p, None);
            let _ = ptrace::detach(p, None);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn suspend_impl(_pid: u32) -> Result<ThreadSuspender> {
    anyhow::bail!("thread suspension requires Linux (ptrace)")
}

#[cfg(not(target_os = "linux"))]
impl Drop for ThreadSuspender {
    fn drop(&mut self) {}
}

#[cfg(target_os = "linux")]
fn read_tids(pid: u32) -> Result<Vec<i32>> {
    let path = format!("/proc/{pid}/task");
    let mut tids = Vec::new();
    for entry in std::fs::read_dir(&path)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && let Ok(tid) = name.parse::<i32>()
        {
            tids.push(tid);
        }
    }
    if tids.is_empty() {
        anyhow::bail!("no threads found for pid {pid}");
    }
    Ok(tids)
}
