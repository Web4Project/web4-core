//! Milestone 1 demo, run end to end with the real `web4` binary: two nodes with
//! separate data directories on this machine, syncing over TCP on loopback.
//! (mDNS is skipped here so the test also passes where multicast is blocked;
//! `web4-net` has its own discovery test.)

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_web4");

fn web4(home: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(BIN).arg("--home").arg(home).args(args).output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn ok(home: &Path, args: &[&str]) -> String {
    let (success, out, err) = web4(home, args);
    assert!(success, "web4 {args:?} failed:\n{out}\n{err}");
    out
}

/// The running server; its output pipe is kept open for as long as it runs.
struct Server(Child, #[allow(dead_code)] BufReader<std::process::ChildStdout>);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn temp_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("web4-cli-demo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn milestone_1_demo() {
    let dir = temp_dir();
    let (a, b) = (dir.join("a"), dir.join("b"));

    // 1-2. init + post on each node.
    let id_a = ok(&a, &["init", "--name", "node-a"]).trim().to_owned();
    let id_b = ok(&b, &["init", "--name", "node-b"]).trim().to_owned();
    assert!(id_a.starts_with("w4id1") && id_b.starts_with("w4id1") && id_a != id_b);
    assert_eq!(ok(&a, &["id"]).trim(), id_a);
    assert!(!web4(&a, &["init"]).0, "second init must fail");
    ok(&a, &["post", "hello from A"]);
    ok(&b, &["post", "hello from B"]);

    // B serves; read its port from the first line of output.
    let mut child = Command::new(BIN)
        .arg("--home")
        .arg(&b)
        .args(["serve", "--port", "0", "--no-mdns"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut line).unwrap();
    let server = Server(child, out);
    let port = line.trim().rsplit(' ').next().unwrap().to_owned();
    let peer = format!("127.0.0.1:{port}");

    // 3. sync.
    let out = ok(&a, &["sync", "--peer", &peer]);
    assert!(out.contains("sent 1, received 1"), "{out}");

    // 4. both feeds show both posts, verified.
    for home in [&a, &b] {
        let feed = ok(home, &["feed"]);
        assert!(feed.contains("hello from A") && feed.contains("hello from B"), "{feed}");
        assert_eq!(feed.matches("verified").count(), 2, "{feed}");
    }

    // Syncing again transfers nothing.
    assert!(ok(&a, &["sync", "--peer", &peer]).contains("sent 0, received 0"));

    // 5. tampering with a stored event makes it rejected (needs `test-tools`).
    drop(server);
    #[cfg(feature = "test-tools")]
    {
        ok(&b, &["debug-tamper"]);
        let feed = ok(&b, &["feed"]);
        assert!(feed.contains("REJECTED"), "{feed}");
        assert_eq!(feed.matches("verified").count(), 1, "{feed}");
    }
    #[cfg(not(feature = "test-tools"))]
    assert!(!web4(&b, &["debug-tamper"]).0, "debug-tamper must not exist in normal builds");

    // Errors are reported, not panics.
    let (success, _, err) = web4(&dir.join("nobody"), &["post", "x"]);
    assert!(!success && err.contains("web4 init"), "{err}");

    std::fs::remove_dir_all(&dir).unwrap();
}
