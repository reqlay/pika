use super::{Method, identity, pe};
use crate::mem::access::{MemoryAccess, linux::LinuxMemoryAccess};
use crate::process::maps::MapRegion;
use crate::process::pid::{ProcessInfo, list_wine_processes};
use anyhow::{Context, Result, ensure};
use clap::Args;
use nix::sys::signal::{self, SaFlags, SigAction, SigHandler, SigSet, Signal};
use nix::unistd::Pid;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

const SESSION_ENV: &str = "PIKA_LAUNCH_SESSION";
static SIGNAL: AtomicI32 = AtomicI32::new(0);

#[derive(Args, Debug)]
pub struct Options {
    #[arg(required_unless_present = "trace_modules")]
    pub dll: Option<PathBuf>,
    #[arg(long, help = "Target executable name, matched case-insensitively")]
    pub process: Option<String>,
    #[arg(long, value_enum, default_value = "iat")]
    pub method: Method,
    #[arg(
        long,
        default_value = "0",
        help = "Seconds to wait after finding the target"
    )]
    pub delay: u32,
    #[arg(long, default_value = "10", value_parser = clap::value_parser!(u64).range(1..=300), help = "Loader timeout in seconds")]
    pub timeout: u64,
    #[arg(long, default_value = "120", value_parser = clap::value_parser!(u32).range(1..), help = "Seconds to wait for a ready game process")]
    pub wait_timeout: u32,
    #[arg(long, help = "Log newly mapped .exe/.dll modules with timestamps")]
    pub trace_modules: bool,
    #[arg(
        long,
        value_name = "MODULE",
        help = "Wait for this module filename (e.g. secur32.dll) before injecting"
    )]
    pub wait_for_module: Option<String>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Also write [pika] messages to a log file"
    )]
    pub log: Option<PathBuf>,
    #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true, value_name = "COMMAND")]
    pub command: Vec<OsString>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProcessKey {
    pid: u32,
    start: String,
}

impl ProcessKey {
    fn read(pid: u32) -> Result<Self> {
        Ok(Self {
            pid,
            start: identity(pid)?,
        })
    }
    fn alive(&self) -> bool {
        identity(self.pid).is_ok_and(|start| start == self.start)
            && process_stat(self.pid).is_ok_and(|(state, _)| state != 'Z' && state != 'X')
    }
}

extern "C" fn receive_signal(number: i32) {
    SIGNAL.store(number, Ordering::Relaxed);
}

struct ProcessGuard {
    actions: Vec<(Signal, SigAction)>,
    subreaper: bool,
}

impl ProcessGuard {
    fn install() -> Result<Self> {
        let subreaper = nix::sys::prctl::get_child_subreaper()?;
        let mut guard = Self {
            actions: Vec::new(),
            subreaper,
        };
        nix::sys::prctl::set_child_subreaper(true)?;
        SIGNAL.store(0, Ordering::Relaxed);
        let handler = SigAction::new(
            SigHandler::Handler(receive_signal),
            SaFlags::SA_RESTART,
            SigSet::empty(),
        );
        for number in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            // The handler only writes a lock-free atomic and calls no library functions.
            let previous = unsafe { signal::sigaction(number, &handler) }?;
            guard.actions.push((number, previous));
        }
        Ok(guard)
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        for (number, previous) in &self.actions {
            // Restore the handlers captured before installing our own.
            let _ = unsafe { signal::sigaction(*number, previous) };
        }
        let _ = nix::sys::prctl::set_child_subreaper(self.subreaper);
    }
}

fn process_stat(pid: u32) -> Result<(char, u32)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let tail = stat.rsplit_once(')').context("invalid process stat")?.1;
    let mut fields = tail.split_whitespace();
    let state = fields
        .next()
        .and_then(|s| s.chars().next())
        .context("missing process state")?;
    let parent = fields.next().context("missing parent PID")?.parse()?;
    Ok((state, parent))
}

fn belongs_to_launch(pid: u32, session: &str, owner: u32) -> bool {
    if !std::fs::metadata(format!("/proc/{pid}"))
        .is_ok_and(|m| m.uid() == nix::unistd::getuid().as_raw())
    {
        return false;
    }
    if let Ok(environment) = std::fs::read(format!("/proc/{pid}/environ")) {
        let marker = format!("{SESSION_ENV}={session}");
        if environment
            .split(|b| *b == 0)
            .any(|entry| entry == marker.as_bytes())
        {
            return true;
        }
    }
    let mut current = pid;
    for _ in 0..128 {
        let Ok((_, parent)) = process_stat(current) else {
            return false;
        };
        if parent == owner {
            return true;
        }
        if parent <= 1 || parent == current {
            return false;
        }
        current = parent;
    }
    false
}

fn select_process(processes: &[ProcessInfo], name: Option<&str>) -> Option<ProcessInfo> {
    let mut matching = processes
        .iter()
        .filter(|p| name.is_none_or(|n| p.name.eq_ignore_ascii_case(n)));
    let selected = matching.next()?;
    matching.next().is_none().then(|| selected.clone())
}

fn has_module(regions: &[MapRegion], name: &str) -> bool {
    regions.iter().any(|m| {
        m.offset == 0
            && Path::new(&m.pathname)
                .file_name()
                .is_some_and(|p| p.to_string_lossy().eq_ignore_ascii_case(name))
    })
}

fn ready(
    pid: u32,
    architecture: pe::Architecture,
    wait_for_module: Option<&str>,
) -> Result<(bool, bool)> {
    let memory = LinuxMemoryAccess;
    let maps = memory.read_maps(pid)?;
    let game_ready = maps
        .iter()
        .filter(|m| m.offset == 0 && m.pathname.to_ascii_lowercase().ends_with(".exe"))
        .any(|m| {
            pe::Image::open(&memory, pid, &maps, m.start)
                .is_ok_and(|i| i.architecture == architecture)
        });
    let loader_ready = maps
        .iter()
        .filter(|m| {
            m.offset == 0
                && ["kernelbase.dll", "kernel32.dll"].iter().any(|n| {
                    Path::new(&m.pathname)
                        .file_name()
                        .is_some_and(|p| p.to_string_lossy().eq_ignore_ascii_case(n))
                })
        })
        .any(|m| {
            pe::Image::open(&memory, pid, &maps, m.start)
                .is_ok_and(|i| i.architecture == architecture && i.export("LoadLibraryW").is_ok())
        });
    let module_ready = wait_for_module.is_none_or(|name| has_module(&maps, name));
    Ok((game_ready && loader_ready, module_ready))
}

fn collect_new_modules(regions: &[MapRegion], seen: &mut HashSet<String>) -> Vec<(u64, String)> {
    let mut added = Vec::new();
    for region in regions {
        if region.offset != 0 || region.pathname.is_empty() {
            continue;
        }
        let lower = region.pathname.to_ascii_lowercase();
        if (lower.ends_with(".exe") || lower.ends_with(".dll")) && seen.insert(lower) {
            let name = Path::new(&region.pathname).file_name().map_or_else(
                || region.pathname.clone(),
                |n| n.to_string_lossy().into_owned(),
            );
            added.push((region.start, name));
        }
    }
    added
}

struct Logger(Option<File>);

impl Logger {
    fn open(path: Option<&Path>) -> Result<Self> {
        let file = path
            .map(|p| {
                File::create(p).with_context(|| format!("cannot open log file {}", p.display()))
            })
            .transpose()?;
        Ok(Self(file))
    }

    fn line(&mut self, message: impl std::fmt::Display) {
        eprintln!("[pika] {message}");
        if let Some(file) = &mut self.0 {
            let _ = writeln!(file, "[pika] {message}");
            let _ = file.flush();
        }
    }
}

fn trace_new_modules(pid: u32, found: Instant, seen: &mut HashSet<String>, log: &mut Logger) {
    if let Ok(regions) = LinuxMemoryAccess.read_maps(pid) {
        let elapsed = found.elapsed().as_secs_f64();
        for (base, name) in collect_new_modules(&regions, seen) {
            log.line(format_args!("+{elapsed:.3}s module: {name} ({base:#x})"));
        }
    }
}

fn forward_signal(number: i32, root: u32, root_start: Option<&str>, target: Option<&ProcessKey>) {
    let Ok(number) = Signal::try_from(number) else {
        return;
    };
    let group = Pid::from_raw(root as i32);
    let root_matches =
        root_start.is_some_and(|start| identity(root).is_ok_and(|current| current == start));
    let group_owned = child_pids()
        .into_iter()
        .any(|pid| nix::unistd::getpgid(Some(Pid::from_raw(pid as i32))).ok() == Some(group));
    if root_matches
        || group_owned
        || target.is_some_and(|p| {
            p.alive() && nix::unistd::getpgid(Some(Pid::from_raw(p.pid as i32))).ok() == Some(group)
        })
    {
        let _ = signal::killpg(group, number);
    }
    if let Some(target) = target.filter(|p| p.alive()) {
        let pid = Pid::from_raw(target.pid as i32);
        if nix::unistd::getpgid(Some(pid)).ok() != Some(group) {
            let _ = signal::kill(pid, number);
        }
    }
}

fn child_pids() -> Vec<u32> {
    let path = format!("/proc/self/task/{}/children", std::process::id());
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect()
}

fn reap_adopted(root: u32) {
    for pid in child_pids().into_iter().filter(|p| *p != root) {
        if process_stat(pid).is_ok_and(|(state, _)| state == 'Z') {
            let _ = nix::sys::wait::waitpid(
                Pid::from_raw(pid as i32),
                Some(nix::sys::wait::WaitPidFlag::WNOHANG),
            );
        }
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1))
}

/// Launch a command and inject into its selected Wine descendant.
pub fn run(options: &Options) -> Result<i32> {
    let (program, arguments) = options
        .command
        .split_first()
        .context("missing launch command")?;
    ensure!(
        options.process.as_ref().is_none_or(|s| !s.is_empty()),
        "process name cannot be empty"
    );
    ensure!(
        options
            .wait_for_module
            .as_ref()
            .is_none_or(|s| !s.is_empty()),
        "wait-for-module name cannot be empty"
    );
    let target = options
        .dll
        .as_ref()
        .map(|path| {
            let dll = path.canonicalize().context("cannot resolve DLL path")?;
            let architecture = pe::file_architecture(&dll)?;
            Ok::<_, anyhow::Error>((dll, architecture))
        })
        .transpose()?;
    let mut log = Logger::open(options.log.as_deref())?;
    let _guard = ProcessGuard::install()?;
    let session = nid::Nanoid::<24>::new().to_string();
    let mut child = Command::new(program)
        .args(arguments)
        .env(SESSION_ENV, &session)
        .process_group(0)
        .spawn()
        .context("could not launch game command")?;
    let root = child.id();
    let root_start = identity(root).ok();
    let deadline = Instant::now() + Duration::from_secs(u64::from(options.wait_timeout));
    let delay = Duration::from_secs(u64::from(options.delay));
    let mut selected: Option<(ProcessKey, Instant)> = None;
    let mut seen_modules = HashSet::new();
    let mut module_ready_at: Option<Instant> = None;
    let mut injection: Option<std::thread::JoinHandle<Result<super::InjectionResult>>> = None;
    let mut attempted = false;
    let mut saw_target = false;
    let mut status = None;
    let mut stopped = false;
    let mut last_problem = String::from("no matching game process found");
    loop {
        let received = SIGNAL.swap(0, Ordering::Relaxed);
        if received != 0 {
            forward_signal(
                received,
                root,
                root_start.as_deref(),
                selected.as_ref().map(|(p, _)| p),
            );
            stopped = true;
        }
        if status.is_none() {
            status = child.try_wait()?;
        }
        reap_adopted(root);
        if injection
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
            && let Some(worker) = injection.take()
        {
            match worker.join() {
                Ok(Ok(result)) => log.line(format_args!(
                    "Loaded {} into PID {} ({}) at {:#x}",
                    target
                        .as_ref()
                        .map_or_else(|| Path::new("<unknown>").display(), |(d, _)| d.display()),
                    result.pid,
                    result.architecture,
                    result.module
                )),
                Ok(Err(error)) => log.line(format_args!("Injection failed: {error:#}")),
                Err(_) => log.line("Injection worker panicked"),
            }
        }
        let candidates: Vec<_> = if !attempted || selected.is_none() {
            list_wine_processes()?
                .into_iter()
                .filter(|p| belongs_to_launch(p.pid, &session, std::process::id()))
                .collect()
        } else {
            Vec::new()
        };
        if !attempted && !stopped {
            if let Some(process) = select_process(&candidates, options.process.as_deref()) {
                if let Ok(key) = ProcessKey::read(process.pid)
                    && selected.as_ref().is_none_or(|(old, _)| old != &key)
                {
                    log.line(format_args!("Found {} (PID {})", process.name, process.pid));
                    selected = Some((key, Instant::now()));
                    seen_modules.clear();
                    module_ready_at = None;
                    saw_target = true;
                }
            } else {
                selected = None;
                seen_modules.clear();
                module_ready_at = None;
                if !candidates.is_empty() {
                    last_problem = format!(
                        "no unique executable match among {}; use --process with its exact name",
                        candidates
                            .iter()
                            .map(|p| format!("{} [{}]", p.name, p.pid))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            }
            if let Some((dll, architecture)) = target.as_ref() {
                if let Some((key, found)) = selected.as_ref().filter(|(key, _)| key.alive()) {
                    let base_elapsed = found.elapsed() >= Duration::from_millis(250);
                    let ready_to_check =
                        options.wait_for_module.is_some() || found.elapsed() >= delay;
                    if base_elapsed && ready_to_check {
                        match ready(key.pid, *architecture, options.wait_for_module.as_deref()) {
                            Ok((true, true)) => {
                                let delay_anchor = if options.wait_for_module.is_some() {
                                    *module_ready_at.get_or_insert_with(Instant::now)
                                } else {
                                    *found
                                };
                                if delay_anchor.elapsed() >= delay {
                                    let pid = key.pid;
                                    let expected = key.start.clone();
                                    let dll = dll.clone();
                                    let timeout = Duration::from_secs(options.timeout);
                                    let method = options.method;
                                    injection = Some(std::thread::spawn(move || {
                                        ensure!(
                                            identity(pid)? == expected,
                                            "target exited before injection"
                                        );
                                        super::inject(pid, &dll, method, timeout)
                                    }));
                                    attempted = true;
                                }
                            }
                            Ok((true, false)) => {
                                if let Some(module) = &options.wait_for_module {
                                    last_problem = format!("waiting for module {module}");
                                }
                            }
                            Ok((false, _)) => {
                                last_problem =
                                    "target has not loaded a matching Windows executable and DLL loader"
                                        .into();
                            }
                            Err(error) => {
                                last_problem = format!("cannot inspect target: {error:#}");
                            }
                        }
                    }
                }
                let delaying = selected.as_ref().is_some_and(|(key, found)| {
                    let anchor = if options.wait_for_module.is_some() {
                        module_ready_at
                    } else {
                        Some(*found)
                    };
                    key.alive() && anchor.is_some_and(|t| t.elapsed() < delay)
                });
                if !attempted && Instant::now() >= deadline && !delaying {
                    log.line(format_args!("Injection skipped: {last_problem}"));
                    attempted = true;
                }
            }
        }
        if options.trace_modules
            && let Some((key, found)) = selected.as_ref().filter(|(key, _)| key.alive())
        {
            trace_new_modules(key.pid, *found, &mut seen_modules, &mut log);
        }
        let target_alive = selected.as_ref().is_some_and(|(key, _)| key.alive());
        if let Some(status) = status.filter(|status| {
            injection.is_none()
                && !target_alive
                && candidates.is_empty()
                && (attempted || target.is_none() || stopped || saw_target || !status.success())
        }) {
            if target.is_some() && !attempted && !stopped && saw_target {
                log.line("Game exited before injection");
            }
            return Ok(exit_code(status));
        }
        let poll_ms = if options.trace_modules || options.wait_for_module.is_some() {
            25
        } else {
            100
        };
        std::thread::sleep(Duration::from_millis(poll_ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn process(pid: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.into(),
            exe_path: name.into(),
        }
    }
    #[test]
    fn selects_exact_case_insensitive_child_name() {
        let processes = [
            process(1, "launcher.exe"),
            process(2, "Game-Win64-Shipping.exe"),
        ];
        assert_eq!(
            select_process(&processes, Some("game-win64-shipping.EXE"))
                .unwrap()
                .pid,
            2
        );
        assert!(select_process(&processes, Some("game")).is_none());
        assert!(select_process(&processes, None).is_none());
    }
    #[test]
    fn duplicate_names_remain_ambiguous() {
        assert!(
            select_process(
                &[process(1, "game.exe"), process(2, "GAME.EXE")],
                Some("game.exe")
            )
            .is_none()
        );
        assert_eq!(
            select_process(&[process(2, "game.exe")], None).unwrap().pid,
            2
        );
    }
    #[test]
    fn collects_new_pe_modules_once_case_insensitively() {
        use crate::process::maps::{Permissions, RegionSafety};
        let region = |start, offset, pathname: &str| MapRegion {
            start,
            end: start + 0x1000,
            permissions: Permissions {
                read: true,
                write: false,
                execute: true,
                shared: false,
            },
            offset,
            device: String::new(),
            inode: 0,
            pathname: pathname.into(),
            safety: RegionSafety::ReadOnly,
        };
        let regions = [
            region(0x0001_4000_0000, 0, "/Z:/game/Game.exe"),
            region(0x0001_4000_1000, 0x1000, "/Z:/game/Game.exe"),
            region(0x7ff0_0000, 0, "/usr/lib/libc.so.6"),
            region(0x7ff1_0000, 0, "/Z:/wine/kernel32.DLL"),
        ];
        let mut seen = HashSet::new();
        let first = collect_new_modules(&regions, &mut seen);
        assert_eq!(
            first,
            vec![
                (0x0001_4000_0000, "Game.exe".into()),
                (0x7ff1_0000, "kernel32.DLL".into()),
            ]
        );
        let again = [
            region(0x7ff1_0000, 0, "/z:/wine/kernel32.dll"),
            region(0x7ff2_0000, 0, "/Z:/game/Engine.dll"),
        ];
        let second = collect_new_modules(&again, &mut seen);
        assert_eq!(second, vec![(0x7ff2_0000, "Engine.dll".into())]);
        assert!(!has_module(&again, "SECUR32.DLL"));
        assert!(has_module(&again, "engine.dll"));
    }
}
