use super::pe::Architecture;
use anyhow::{Result, ensure};

std::arch::global_asm!(include_str!("stubs.S"));

unsafe extern "C" {
    static pika_inject_x64_begin: u8;
    static pika_inject_x64_end: u8;
    static pika_inject_x86_begin: u8;
    static pika_inject_x86_end: u8;
}

pub(super) fn build(architecture: Architecture, data: u64, original: u64) -> Result<Vec<u8>> {
    let (begin, end) = match architecture {
        Architecture::X64 => (
            std::ptr::addr_of!(pika_inject_x64_begin),
            std::ptr::addr_of!(pika_inject_x64_end),
        ),
        Architecture::X86 => (
            std::ptr::addr_of!(pika_inject_x86_begin),
            std::ptr::addr_of!(pika_inject_x86_end),
        ),
    };
    // These linker symbols bound immutable bytes in the same assembly section.
    let mut bytes =
        unsafe { std::slice::from_raw_parts(begin, end as usize - begin as usize) }.to_vec();
    match architecture {
        Architecture::X64 => {
            replace(
                &mut bytes,
                &0x1122_3344_5566_7788u64.to_le_bytes(),
                &data.to_le_bytes(),
            )?;
            replace(
                &mut bytes,
                &0x8877_6655_4433_2211u64.to_le_bytes(),
                &original.to_le_bytes(),
            )?;
        }
        Architecture::X86 => {
            let data = u32::try_from(data)?;
            u32::try_from(original)?;
            replace(
                &mut bytes,
                &0x1122_3344u32.to_le_bytes(),
                &data.to_le_bytes(),
            )?;
            replace(
                &mut bytes,
                &0x5566_7788u32.to_le_bytes(),
                &data
                    .checked_add(16)
                    .ok_or_else(|| anyhow::anyhow!("address overflow"))?
                    .to_le_bytes(),
            )?;
        }
    }
    Ok(bytes)
}

fn replace(bytes: &mut [u8], marker: &[u8], value: &[u8]) -> Result<()> {
    let offsets: Vec<_> = bytes
        .windows(marker.len())
        .enumerate()
        .filter_map(|(i, b)| (b == marker).then_some(i))
        .collect();
    ensure!(offsets.len() == 1, "invalid loader template");
    bytes[offsets[0]..offsets[0] + marker.len()].copy_from_slice(value);
    Ok(())
}
