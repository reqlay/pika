use super::*;
use crate::mem::access::MockMemoryAccess;
use crate::process::maps::parse_maps;

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn fixture(architecture: Architecture) -> MockMemoryAccess {
    let mut bytes = vec![0; 0x5000];
    bytes[..2].copy_from_slice(b"MZ");
    put32(&mut bytes, 60, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    let (machine, magic, optional_size, directories) = match architecture {
        Architecture::X86 => (0x14c, 0x10b, 224, 96),
        Architecture::X64 => (0x8664, 0x20b, 240, 112),
    };
    put16(&mut bytes, 0x84, machine);
    put16(&mut bytes, 0x86, 2);
    put16(&mut bytes, 0x94, optional_size);
    put16(&mut bytes, 0x98, magic);
    put32(&mut bytes, 0x98 + 56, 0x5000);
    put32(&mut bytes, 0x98 + directories - 4, 16);
    put32(&mut bytes, 0x98 + directories, 0x400);
    put32(&mut bytes, 0x98 + directories + 4, 0x80);
    put32(&mut bytes, 0x98 + directories + 8, 0x600);
    put32(&mut bytes, 0x98 + directories + 12, 40);
    let sections = 0x98 + usize::from(optional_size);
    for (index, start, used, flags) in [
        (0, 0x1000, 0x400, 0x6000_0020),
        (1, 0x3000, 0x200, 0xc000_0040),
    ] {
        let offset = sections + index * 40;
        put32(&mut bytes, offset + 8, used);
        put32(&mut bytes, offset + 12, start);
        put32(&mut bytes, offset + 16, used);
        put32(&mut bytes, offset + 36, flags);
    }
    put32(&mut bytes, 0x400 + 20, 1);
    put32(&mut bytes, 0x400 + 24, 1);
    put32(&mut bytes, 0x400 + 28, 0x500);
    put32(&mut bytes, 0x400 + 32, 0x510);
    put32(&mut bytes, 0x400 + 36, 0x520);
    put32(&mut bytes, 0x500, 0x1000);
    put32(&mut bytes, 0x510, 0x540);
    bytes[0x540..0x54c].copy_from_slice(b"LoadLibraryW");
    put32(&mut bytes, 0x600, 0x680);
    put32(&mut bytes, 0x600 + 16, 0x700);
    put32(&mut bytes, 0x680, 0x800);
    put32(&mut bytes, 0x700, 0x0040_1000);
    bytes[0x802..0x808].copy_from_slice(b"Sleep\0");
    let memory = MockMemoryAccess::new(1);
    memory.add_region(0x0040_0000, bytes);
    memory.set_maps(parse_maps("400000-401000 r--p 00000000 00:00 0 /test.exe\n401000-403000 r-xp 00001000 00:00 0 /test.exe\n403000-405000 rw-p 00003000 00:00 0 /test.exe").unwrap());
    memory
}

#[test]
fn resolves_both_pe_formats_and_padding() {
    for architecture in [Architecture::X86, Architecture::X64] {
        let memory = fixture(architecture);
        let maps = memory.read_maps(1).unwrap();
        let image = Image::open(&memory, 1, &maps, 0x0040_0000).unwrap();
        assert_eq!(image.architecture, architecture);
        assert_eq!(image.export("LoadLibraryW").unwrap(), 0x0040_1000);
        assert_eq!(image.import("Sleep").unwrap(), (0x0040_0700, 0x0040_1000));
        assert_eq!(image.padding(256, true).unwrap(), 0x0040_1400);
        assert_eq!(image.padding(256, false).unwrap(), 0x0040_3200);
    }
}

#[test]
fn rejects_invalid_exports_and_skips_occupied_padding() {
    let memory = fixture(Architecture::X86);
    let maps = memory.read_maps(1).unwrap();
    let image = Image::open(&memory, 1, &maps, 0x0040_0000).unwrap();
    memory.write_value(0x0040_0500, 0x440u32);
    assert!(image.export("LoadLibraryW").is_err());
    memory.write_value(0x0040_0500, 0x9000u32);
    assert!(image.export("LoadLibraryW").is_err());
    memory.write_value(0x0040_1400, 1u8);
    assert_eq!(image.padding(256, true).unwrap(), 0x0040_1410);
    assert!(Image::open(&memory, 1, &maps, u64::MAX - 32).is_err());
}

#[test]
fn templates_patch_full_addresses_and_reject_x86_overflow() {
    let x86 = stub::build(Architecture::X86, 0x2000_0000, 0x3000_0000).unwrap();
    let x64 = stub::build(Architecture::X64, 0x1234_5678_0000, 0xabcd_ef01_0000).unwrap();
    assert!(x86.windows(4).any(|b| b == 0x2000_0010u32.to_le_bytes()));
    assert!(
        x64.windows(8)
            .any(|b| b == 0x1234_5678_0000u64.to_le_bytes())
    );
    assert!(
        x64.windows(8)
            .any(|b| b == 0xabcd_ef01_0000u64.to_le_bytes())
    );
    assert!(stub::build(Architecture::X86, 0x1_0000_0000, 1).is_err());
}

#[test]
#[ignore = "requires gcc with 32-bit multilib and a host permitting 32-bit execution"]
fn executes_x86_stub_with_concurrent_callers() {
    execute_stub(Architecture::X86, "32");
}

#[test]
#[ignore = "requires gcc and executable mmap support"]
fn executes_x64_stub_with_concurrent_callers() {
    execute_stub(Architecture::X64, "64");
}

fn execute_stub(architecture: Architecture, bits: &str) {
    let directory =
        std::env::temp_dir().join(format!("pika-stub-test-{}-{bits}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let code = stub::build(architecture, 0x2000_0000, 0x3000_0000).unwrap();
    let stub_path = directory.join("stub.bin");
    std::fs::write(&stub_path, code).unwrap();
    let binary = directory.join("test");
    let source = Path::new(file!()).parent().unwrap().join("stub_test.c");
    assert!(
        std::process::Command::new("gcc")
            .arg(format!("-m{bits}"))
            .args(["-O2", "-pthread", "-no-pie", "-o"])
            .arg(&binary)
            .arg(source)
            .status()
            .unwrap()
            .success()
    );
    let status = std::process::Command::new(binary)
        .arg(stub_path)
        .status()
        .unwrap();
    assert!(status.success(), "stub execution failed: {status}");
    std::fs::remove_dir_all(directory).unwrap();
}
