mod pe;
mod stub;
pub mod wrapper;

use crate::mem::access::{MemoryAccess, linux::LinuxMemoryAccess};
use crate::process::maps::RegionSafety;
use anyhow::{Context, Result, bail, ensure};
use clap::ValueEnum;
use pe::{Architecture, Image};
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Method {
    Iat,
}

#[derive(Debug, Serialize)]
pub struct InjectionResult {
    pub pid: u32,
    pub module: u64,
    pub architecture: &'static str,
}

struct Target {
    pid: u32,
    identity: String,
    memory: LinuxMemoryAccess,
    _lock: File,
}

impl Target {
    fn open(pid: u32) -> Result<Self> {
        ensure!(pid > 0 && i32::try_from(pid).is_ok(), "invalid PID");
        ensure!(
            std::fs::metadata(format!("/proc/{pid}"))?.uid() == nix::unistd::getuid().as_raw(),
            "target belongs to another user"
        );
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))?;
        ensure!(
            crate::process::pid::is_wine_binary(&exe.to_string_lossy()),
            "target is not a Wine process"
        );
        let identity = identity(pid)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/{pid}/mem"))
            .context("cannot access target memory; check ptrace permissions")?;
        lock.try_lock()
            .context("another injection is active for this process")?;
        ensure!(
            identity == self::identity(pid)?,
            "target changed during setup"
        );
        Ok(Self {
            pid,
            identity,
            memory: LinuxMemoryAccess,
            _lock: lock,
        })
    }

    fn read(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        ensure!(
            self.identity == identity(self.pid)?,
            "target process changed"
        );
        let maps = self.memory.read_maps(self.pid)?;
        pe::read(&self.memory, self.pid, &maps, address, size)
    }

    fn write(&self, address: u64, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.identity == identity(self.pid)?,
            "target process changed"
        );
        let maps = self.memory.read_maps(self.pid)?;
        let end = address
            .checked_add(bytes.len() as u64)
            .context("address overflow")?;
        let region = maps
            .iter()
            .find(|m| m.start <= address && end <= m.end)
            .context("write outside mapping")?;
        match region.safety {
            RegionSafety::Safe => ensure!(
                self.memory.write(self.pid, address, bytes)? == bytes.len(),
                "partial memory write"
            ),
            RegionSafety::ReadOnly if region.permissions.read && !region.permissions.shared => {
                crate::mem::patch::write_code(self.pid, address, bytes)?;
            }
            _ => bail!(
                "write rejected for {:?} mapping {}",
                region.safety,
                region.pathname
            ),
        }
        Ok(())
    }
}

fn identity(pid: u32) -> Result<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let fields = stat.rsplit_once(')').context("invalid process stat")?.1;
    Ok(fields
        .split_whitespace()
        .nth(19)
        .context("missing process start time")?
        .to_owned())
}

struct Hook<'a> {
    target: &'a Target,
    slot: u64,
    original: Vec<u8>,
    replacement: Vec<u8>,
    active: bool,
}

impl Hook<'_> {
    fn restore(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        let current = self.target.read(self.slot, self.original.len())?;
        if current != self.original {
            let partial_write = (1..current.len()).any(|split| {
                current[..split] == self.replacement[..split]
                    && current[split..] == self.original[split..]
            });
            ensure!(
                current == self.replacement || partial_write,
                "import slot changed externally; restoration aborted"
            );
            self.target.write(self.slot, &self.original)?;
        }
        self.active = false;
        Ok(())
    }
}

impl Drop for Hook<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            tracing::error!(%error, "could not restore import slot");
        }
    }
}

/// Load a matching Windows DLL through a live game's import table.
pub fn inject(pid: u32, path: &Path, method: Method, timeout: Duration) -> Result<InjectionResult> {
    match method {
        Method::Iat => inject_iat(pid, path, timeout),
    }
}

fn inject_iat(pid: u32, path: &Path, timeout: Duration) -> Result<InjectionResult> {
    ensure!(
        !timeout.is_zero() && timeout <= Duration::from_secs(300),
        "timeout must be between 1 and 300 seconds"
    );
    let path = path.canonicalize().context("cannot resolve DLL path")?;
    let architecture = pe::file_architecture(&path)?;
    let path_text = path.to_str().context("DLL path must be UTF-8")?;
    let windows_path: Vec<u8> = format!("Z:{}", path_text.replace('/', "\\"))
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    ensure!(windows_path.len() <= 65534, "DLL path is too long");
    let target = Target::open(pid)?;
    let local = std::fs::metadata(&path)?;
    let remote = std::fs::metadata(format!("/proc/{pid}/root{path_text}"))
        .context("DLL path is not visible inside the target's filesystem")?;
    ensure!(
        local.dev() == remote.dev() && local.ino() == remote.ino(),
        "DLL path resolves to a different file in the target"
    );
    let maps = target.memory.read_maps(pid)?;
    let images: Vec<_> = maps
        .iter()
        .filter(|m| m.offset == 0 && m.permissions.read && m.safety != RegionSafety::NeverTouch)
        .filter_map(|m| {
            Image::open(&target.memory, pid, &maps, m.start)
                .ok()
                .map(|image| (m, image))
        })
        .collect();
    let main = images
        .iter()
        .find(|(m, _)| m.pathname.to_ascii_lowercase().ends_with(".exe"))
        .context("no Windows executable found in target")?;
    ensure!(
        main.1.architecture == architecture,
        "DLL architecture does not match target executable"
    );
    let loader = ["kernelbase.dll", "kernel32.dll"]
        .iter()
        .find_map(|name| {
            images
                .iter()
                .filter(|(m, i)| {
                    i.architecture == architecture
                        && Path::new(&m.pathname)
                            .file_name()
                            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(name))
                })
                .find_map(|(_, i)| i.export("LoadLibraryW").ok())
        })
        .context("could not resolve LoadLibraryW in target")?;
    let candidates: Vec<_> = images
        .iter()
        .filter(|(m, i)| {
            i.architecture == architecture
                && maps.iter().any(|region| {
                    region.pathname == m.pathname && region.safety == RegionSafety::Safe
                })
                && (m.pathname.to_ascii_lowercase().ends_with(".exe")
                    || m.pathname.to_ascii_lowercase().ends_with(".dll"))
        })
        .collect();
    let functions = [
        "QueryPerformanceCounter",
        "GetTickCount64",
        "GetTickCount",
        "PeekMessageW",
        "Sleep",
        "SleepEx",
    ];
    let (slot, original) = functions
        .iter()
        .find_map(|name| candidates.iter().find_map(|(_, i)| i.import(name).ok()))
        .context("no suitable game import found")?;
    let data_size = 32 + windows_path.len();
    let stub_size = stub::build(architecture, 0, original)?.len();
    let data_address = candidates
        .iter()
        .find_map(|(_, i)| i.padding(data_size, false).ok())
        .context("no writable game-section padding available")?;
    let stub_address = candidates
        .iter()
        .find_map(|(_, i)| i.padding(stub_size, true).ok())
        .context("no executable game-section padding available")?;
    let code = stub::build(architecture, data_address, original)?;
    let width = architecture.width();
    let mut data = vec![0; data_size];
    data[8..8 + width].copy_from_slice(&loader.to_le_bytes()[..width]);
    data[16..16 + width].copy_from_slice(&original.to_le_bytes()[..width]);
    data[32..].copy_from_slice(&windows_path);
    let original_slot = original.to_le_bytes()[..width].to_vec();
    let replacement = stub_address.to_le_bytes()[..width].to_vec();
    ensure!(
        target.read(slot, width)? == original_slot,
        "import changed during preparation"
    );
    ensure!(
        target
            .read(data_address, data_size)?
            .iter()
            .all(|b| *b == 0)
            && target
                .read(stub_address, code.len())?
                .iter()
                .all(|b| *b == 0),
        "section padding changed during preparation"
    );
    let prepared = (|| -> Result<()> {
        target.write(data_address, &data)?;
        target.write(stub_address, &code)?;
        ensure!(
            target.read(slot, width)? == original_slot,
            "import changed before publication"
        );
        Ok(())
    })();
    if let Err(error) = prepared {
        let code_restored = target.write(stub_address, &vec![0; code.len()]);
        let data_restored = target.write(data_address, &vec![0; data_size]);
        if let Err(restore_error) = code_restored.and(data_restored) {
            return Err(error.context(format!(
                "could not roll back unused padding: {restore_error}"
            )));
        }
        return Err(error);
    }
    let mut hook = Hook {
        target: &target,
        slot,
        original: original_slot,
        replacement,
        active: true,
    };
    target.write(slot, &hook.replacement)?;
    let result = wait_for_loader(&target, data_address, architecture, timeout);
    hook.restore()
        .context("failed to restore import after injection")?;
    // A thread may already hold the stub address, so its bytes must remain valid after restoration.
    result
}

fn wait_for_loader(
    target: &Target,
    data: u64,
    architecture: Architecture,
    timeout: Duration,
) -> Result<InjectionResult> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let state = target.read(data, 4)?;
        if u32::from_le_bytes(state.as_slice().try_into()?) == 2 {
            let bytes = target.read(data + 24, architecture.width())?;
            let mut pointer = [0; 8];
            pointer[..bytes.len()].copy_from_slice(&bytes);
            let module = u64::from_le_bytes(pointer);
            let error = u32::from_le_bytes(target.read(data + 4, 4)?.as_slice().try_into()?);
            ensure!(
                module != 0,
                "LoadLibraryW failed with Windows error {error}"
            );
            return Ok(InjectionResult {
                pid: target.pid,
                module,
                architecture: if architecture == Architecture::X86 {
                    "x86"
                } else {
                    "x64"
                },
            });
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    bail!("timed out waiting for the game import; an in-flight loader call may still complete")
}

#[cfg(test)]
mod tests;
