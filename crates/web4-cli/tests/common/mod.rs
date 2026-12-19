//! Helpers for running the real `web4` binary in tests.
#![allow(dead_code)] // each test file uses a different part

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_web4");

/// Run `web4 --home HOME ARGS…`: success, stdout, stderr.
pub fn web4(home: &Path, args: &[&str]) -> (bool, String, String) {
    web4_at(None, home, args)
}

/// The same with a pretended time (only builds with `test-tools` obey it).
pub fn web4_at(now: Option<u64>, home: &Path, args: &[&str]) -> (bool, String, String) {
    let mut cmd = Command::new(BIN);
    if let Some(t) = now {
        cmd.env("WEB4_TEST_NOW", t.to_string());
    }
    let out = cmd.arg("--home").arg(home).args(args).stdin(Stdio::null()).output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Run a command that must succeed; returns its stdout.
pub fn ok(home: &Path, args: &[&str]) -> String {
    let (success, out, err) = web4(home, args);
    assert!(success, "web4 {args:?} failed:\n{out}\n{err}");
    out
}

/// Run a command that must fail; returns its stderr.
pub fn fails(home: &Path, args: &[&str]) -> String {
    let (success, out, err) = web4(home, args);
    assert!(!success, "web4 {args:?} should have failed:\n{out}\n{err}");
    err
}

/// A running `web4 serve`; its output pipe is kept open for as long as it runs.
pub struct Server {
    child: Child,
    _out: BufReader<ChildStdout>,
    /// Address for `web4 sync --peer`.
    pub addr: String,
}

impl Server {
    pub fn start(home: &Path) -> Self {
        Self::start_at(None, home)
    }

    /// The same with a pretended time, which then stands still.
    pub fn start_at(now: Option<u64>, home: &Path) -> Self {
        let mut cmd = Command::new(BIN);
        if let Some(t) = now {
            cmd.env("WEB4_TEST_NOW", t.to_string());
        }
        let mut child = cmd
            .arg("--home")
            .arg(home)
            .args(["serve", "--port", "0", "--no-mdns"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let addr = format!("127.0.0.1:{}", line.trim().rsplit(' ').next().unwrap());
        Self { child, _out: out, addr }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A fresh directory for one test.
pub fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("web4-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
