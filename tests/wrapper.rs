#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn fixture() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::copy("/bin/sleep", directory.path().join("wine")).unwrap();
    let mut dll = vec![0; 256];
    dll[..2].copy_from_slice(b"MZ");
    dll[60..64].copy_from_slice(&128u32.to_le_bytes());
    dll[128..132].copy_from_slice(b"PE\0\0");
    dll[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
    dll[150..152].copy_from_slice(&0x2000u16.to_le_bytes());
    dll[152..154].copy_from_slice(&0x20bu16.to_le_bytes());
    std::fs::write(directory.path().join("test.dll"), dll).unwrap();
    directory
}

fn wrapper(directory: &tempfile::TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pika"));
    command
        .arg("wrap")
        .arg(directory.path().join("test.dll"))
        .args(["--wait-timeout", "2", "--process", "GAME.exe", "--"]);
    command
}

#[test]
fn preserves_command_arguments_and_exit_code() {
    let directory = fixture();
    let output = wrapper(&directory)
        .args([
            "/bin/sh",
            "-c",
            "printf '%s\\n' \"$@\"; exit 7",
            "sh",
            "two words",
            "--delay",
            "$(literal)",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "two words\n--delay\n$(literal)\n"
    );
}

#[test]
fn finds_reparented_child_and_excludes_unrelated_game() {
    let directory = fixture();
    let wine = directory.path().join("wine");
    let mut unrelated = Command::new(&wine)
        .arg0("Game.exe")
        .arg("2")
        .spawn()
        .unwrap();
    let script = format!(
        "(sleep 0.2; exec -a Game.exe '{}' 0.8) & exit 0",
        wine.display()
    );
    let start = Instant::now();
    let output = wrapper(&directory)
        .args(["/bin/bash", "-c", &script])
        .output()
        .unwrap();
    let _ = unrelated.kill();
    let _ = unrelated.wait();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("Found Game.exe"), "{stderr}");
    assert!(!stderr.contains(&format!("PID {}", unrelated.id())));
    assert!(start.elapsed() >= Duration::from_millis(900));
}

#[test]
fn forwards_termination_to_game() {
    let directory = fixture();
    let script = format!(
        "exec -a Game.exe '{}' 10",
        directory.path().join("wine").display()
    );
    let mut child = wrapper(&directory)
        .args(["/bin/bash", "-c", &script])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let pid = line
        .split("PID ")
        .nth(1)
        .and_then(|s| s.strip_suffix(")\n"))
        .and_then(|s| s.parse::<i32>().ok());
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    let status = child.wait().unwrap();
    assert!(line.contains("Found Game.exe"), "{line}");
    assert_eq!(status.code(), Some(143));
    assert!(!std::path::Path::new(&format!("/proc/{}", pid.unwrap())).exists());
}

#[test]
fn writes_pika_messages_to_log_file() {
    let directory = fixture();
    let log_path = directory.path().join("pika.log");
    let script = format!(
        "exec -a Game.exe '{}' 0.3",
        directory.path().join("wine").display()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_pika"))
        .arg("wrap")
        .arg(directory.path().join("test.dll"))
        .args(["--wait-timeout", "2", "--process", "GAME.exe", "--log"])
        .arg(&log_path)
        .args(["--", "/bin/bash", "-c", &script])
        .output()
        .unwrap();
    assert!(output.status.success());
    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(log.contains("[pika] Found Game.exe"), "{log}");
}

#[test]
fn trace_modules_works_without_dll_and_requires_dll_otherwise() {
    let directory = fixture();
    let script = format!(
        "exec -a Game.exe '{}' 0.2",
        directory.path().join("wine").display()
    );
    let trace_only = Command::new(env!("CARGO_BIN_EXE_pika"))
        .args(["wrap", "--trace-modules", "--process", "GAME.exe", "--"])
        .args(["/bin/bash", "-c", &script])
        .output()
        .unwrap();
    let stderr = String::from_utf8(trace_only.stderr).unwrap();
    assert!(trace_only.status.success(), "{stderr}");
    assert!(stderr.contains("[pika] Found Game.exe"), "{stderr}");
    assert!(!stderr.contains("exited before injection"), "{stderr}");
    assert!(!stderr.contains("Injection skipped"), "{stderr}");

    let missing_dll = Command::new(env!("CARGO_BIN_EXE_pika"))
        .args(["wrap", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!missing_dll.status.success());
}
