use crate::mem::access::MemoryAccess;
use crate::process::maps::{MapRegion, RegionSafety};
use anyhow::{Context, Result, bail, ensure};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Architecture {
    X86,
    X64,
}

impl Architecture {
    pub(super) fn width(self) -> usize {
        if self == Self::X86 { 4 } else { 8 }
    }
}

pub(super) struct Image<'a> {
    memory: &'a dyn MemoryAccess,
    pid: u32,
    maps: &'a [MapRegion],
    pub base: u64,
    pub architecture: Architecture,
    size: u64,
    optional: u64,
    optional_size: u64,
    sections: u64,
    section_count: u16,
}

pub(super) fn read(
    memory: &dyn MemoryAccess,
    pid: u32,
    maps: &[MapRegion],
    address: u64,
    size: usize,
) -> Result<Vec<u8>> {
    let end = address
        .checked_add(size as u64)
        .context("address overflow")?;
    let mut cursor = address;
    for map in maps {
        if cursor >= map.start && cursor < map.end {
            ensure!(
                map.permissions.read && map.safety != RegionSafety::NeverTouch,
                "unreadable memory at {cursor:#x}"
            );
            cursor = end.min(map.end);
            if cursor == end {
                break;
            }
        }
    }
    ensure!(cursor == end, "unmapped memory at {cursor:#x}");
    let mut bytes = vec![0; size];
    ensure!(
        memory.read(pid, address, &mut bytes)? == size,
        "partial memory read at {address:#x}"
    );
    Ok(bytes)
}

fn word(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("truncated PE field")?
            .try_into()?,
    ))
}

fn dword(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated PE field")?
            .try_into()?,
    ))
}

pub(super) fn file_architecture(path: &std::path::Path) -> Result<Architecture> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    let mut dos = [0; 64];
    file.read_exact(&mut dos)?;
    ensure!(&dos[..2] == b"MZ", "DLL has no DOS header");
    let offset = u64::from(dword(&dos, 60)?);
    ensure!(
        offset >= 64 && offset <= file.metadata()?.len().saturating_sub(26),
        "invalid PE offset"
    );
    file.seek(SeekFrom::Start(offset))?;
    let mut header = [0; 26];
    file.read_exact(&mut header)?;
    ensure!(&header[..4] == b"PE\0\0", "DLL has no PE header");
    ensure!(word(&header, 22)? & 0x2000 != 0, "PE file is not a DLL");
    architecture(word(&header, 4)?, word(&header, 24)?)
}

fn architecture(machine: u16, magic: u16) -> Result<Architecture> {
    match (machine, magic) {
        (0x14c, 0x10b) => Ok(Architecture::X86),
        (0x8664, 0x20b) => Ok(Architecture::X64),
        _ => bail!("unsupported PE architecture {machine:#x}/{magic:#x}"),
    }
}

impl<'a> Image<'a> {
    pub(super) fn open(
        memory: &'a dyn MemoryAccess,
        pid: u32,
        maps: &'a [MapRegion],
        base: u64,
    ) -> Result<Self> {
        let dos = read(memory, pid, maps, base, 64)?;
        ensure!(&dos[..2] == b"MZ", "invalid DOS signature");
        let nt_offset = u64::from(dword(&dos, 60)?);
        ensure!((64..=0x0010_0000).contains(&nt_offset), "invalid PE offset");
        let nt = base.checked_add(nt_offset).context("PE address overflow")?;
        let header = read(memory, pid, maps, nt, 24)?;
        ensure!(&header[..4] == b"PE\0\0", "invalid PE signature");
        let optional_size = u64::from(word(&header, 20)?);
        ensure!(
            (96..=4096).contains(&optional_size),
            "invalid optional header size"
        );
        let optional = nt + 24;
        let bytes = read(memory, pid, maps, optional, optional_size as usize)?;
        let architecture = architecture(word(&header, 4)?, word(&bytes, 0)?)?;
        let size = u64::from(dword(&bytes, 56)?);
        ensure!(
            size > nt_offset + 24 + optional_size && size <= 0x8000_0000,
            "invalid image size"
        );
        base.checked_add(size).context("PE address overflow")?;
        if architecture == Architecture::X86 {
            ensure!(
                base + size <= 0x1_0000_0000,
                "32-bit image outside address space"
            );
        }
        let section_count = word(&header, 6)?;
        ensure!((1..=96).contains(&section_count), "invalid section count");
        let sections = optional + optional_size - base;
        ensure!(
            sections + u64::from(section_count) * 40 <= size,
            "section table outside image"
        );
        Ok(Self {
            memory,
            pid,
            maps,
            base,
            architecture,
            size,
            optional: optional - base,
            optional_size,
            sections,
            section_count,
        })
    }

    fn bytes(&self, rva: u64, size: usize) -> Result<Vec<u8>> {
        ensure!(
            rva.checked_add(size as u64)
                .is_some_and(|end| end <= self.size),
            "PE RVA outside image"
        );
        read(self.memory, self.pid, self.maps, self.base + rva, size)
    }

    fn pointer(&self, rva: u64) -> Result<u64> {
        let bytes = self.bytes(rva, self.architecture.width())?;
        Ok(if self.architecture == Architecture::X86 {
            u64::from(dword(&bytes, 0)?)
        } else {
            u64::from_le_bytes(bytes.as_slice().try_into()?)
        })
    }

    fn directory(&self, index: u64) -> Result<(u64, usize)> {
        let start = if self.architecture == Architecture::X86 {
            96
        } else {
            112
        };
        ensure!(
            start + (index + 1) * 8 <= self.optional_size,
            "missing PE directory"
        );
        let count = dword(&self.bytes(self.optional + start - 4, 4)?, 0)?;
        ensure!(index < u64::from(count), "missing PE directory");
        let entry = self.bytes(self.optional + start + index * 8, 8)?;
        let rva = u64::from(dword(&entry, 0)?);
        let size = dword(&entry, 4)? as usize;
        ensure!(
            rva != 0 && size != 0 && rva + size as u64 <= self.size,
            "invalid PE directory"
        );
        Ok((rva, size))
    }

    fn matches(&self, rva: u64, name: &str) -> bool {
        self.bytes(rva, name.len() + 1)
            .is_ok_and(|bytes| bytes[..name.len()] == *name.as_bytes() && bytes[name.len()] == 0)
    }

    pub(super) fn export(&self, name: &str) -> Result<u64> {
        let (rva, size) = self.directory(0)?;
        ensure!(size >= 40, "truncated export directory");
        let directory = self.bytes(rva, 40)?;
        let functions = dword(&directory, 20)?;
        let count = dword(&directory, 24)?;
        ensure!(functions <= 65536 && count <= 65536, "invalid export count");
        let addresses = self.bytes(u64::from(dword(&directory, 28)?), functions as usize * 4)?;
        let names = self.bytes(u64::from(dword(&directory, 32)?), count as usize * 4)?;
        let ordinals = self.bytes(u64::from(dword(&directory, 36)?), count as usize * 2)?;
        for index in 0..count as usize {
            if !self.matches(u64::from(dword(&names, index * 4)?), name) {
                continue;
            }
            let ordinal = usize::from(word(&ordinals, index * 2)?);
            ensure!(ordinal < functions as usize, "invalid export ordinal");
            let target = u64::from(dword(&addresses, ordinal * 4)?);
            ensure!(
                target != 0 && !(rva..rva + size as u64).contains(&target),
                "forwarded or empty export {name}"
            );
            self.bytes(target, 1)?;
            let address = self.base + target;
            ensure!(
                self.maps
                    .iter()
                    .any(|m| m.start <= address && address < m.end && m.permissions.execute),
                "export is not executable"
            );
            return Ok(address);
        }
        bail!("export {name} not found")
    }

    pub(super) fn import(&self, name: &str) -> Result<(u64, u64)> {
        let (rva, size) = self.directory(1)?;
        let width = self.architecture.width() as u64;
        for index in 0..(size / 20).min(512) {
            let descriptor = self.bytes(rva + index as u64 * 20, 20)?;
            let names = u64::from(dword(&descriptor, 0)?);
            let slots = u64::from(dword(&descriptor, 16)?);
            if descriptor.iter().all(|b| *b == 0) {
                break;
            }
            if names == 0 || slots == 0 {
                continue;
            }
            for entry in 0..4096 {
                let value = self.pointer(names + entry * width)?;
                if value == 0 {
                    break;
                }
                if value & (1 << (width * 8 - 1)) != 0 {
                    continue;
                }
                if !self.matches(value + 2, name) {
                    continue;
                }
                let target = self.pointer(slots + entry * width)?;
                ensure!(target != 0, "unresolved import {name}");
                let address = self.base + slots + entry * width;
                ensure!(address.is_multiple_of(width), "unaligned import slot");
                return Ok((address, target));
            }
        }
        bail!("import {name} not found")
    }

    pub(super) fn padding(&self, needed: usize, executable: bool) -> Result<u64> {
        for index in 0..u64::from(self.section_count) {
            let section = self.bytes(self.sections + index * 40, 40)?;
            let start = u64::from(dword(&section, 12)?);
            let used = u64::from(dword(&section, 8)?.max(dword(&section, 16)?));
            let flags = dword(&section, 36)?;
            if used == 0
                || (if executable {
                    flags & 0x2000_0000 == 0
                } else {
                    flags & 0x8000_0000 == 0 || flags & 0x2000_0000 != 0
                })
            {
                continue;
            }
            let address = (start + used + 15) & !15;
            let end = (start + used + 4095) & !4095;
            if address + needed as u64 > end || end > self.size {
                continue;
            }
            let overlaps = (0..u64::from(self.section_count)).any(|other| {
                if other == index {
                    return false;
                }
                let Ok(s) = self.bytes(self.sections + other * 40, 40) else {
                    return true;
                };
                let Ok(next) = dword(&s, 12) else {
                    return true;
                };
                u64::from(next) >= start && u64::from(next) < end
            });
            if overlaps {
                continue;
            }
            for position in (address..=end - needed as u64).step_by(16) {
                let absolute = self.base + position;
                let suitable = self.maps.iter().any(|m| {
                    absolute >= m.start
                        && absolute + needed as u64 <= m.end
                        && m.permissions.execute == executable
                        && (if executable {
                            m.safety == RegionSafety::ReadOnly
                        } else {
                            m.safety == RegionSafety::Safe
                        })
                });
                if suitable && self.bytes(position, needed)?.iter().all(|b| *b == 0) {
                    return Ok(absolute);
                }
            }
        }
        bail!("no suitable PE section padding")
    }
}
