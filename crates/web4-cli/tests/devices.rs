//! Several devices under one identity, with the real `web4` binary.

mod common;
use common::{Server, fails, ok, temp_dir, web4};
use std::path::Path;

/// Link `new` to the identity on `primary`; returns the `w4cert1…` string.
fn link(primary: &Path, new: &Path, name: &str) -> String {
    let request = ok(new, &["device", "link-request", "--name", name]);
    let answer = ok(primary, &["device", "approve", request.trim(), "--yes"]);
    ok(new, &["device", "link-finish", answer.trim()]);
    answer.trim().to_owned()
}

#[test]
fn two_devices_one_identity() {
    let dir = temp_dir("devices");
    let (a, b) = (dir.join("a"), dir.join("b"));
    let id = ok(&a, &["init", "--name", "laptop"]);

    // Before linking is finished, the new device can do nothing else.
    let request = ok(&b, &["device", "link-request", "--name", "phone"]);
    assert!(request.starts_with("w4link1"));
    assert_eq!(ok(&b, &["device", "link-request"]), request, "asking again changes nothing");
    assert!(fails(&b, &["post", "x"]).contains("link-finish"));
    assert!(fails(&b, &["init"]).contains("another --home"));

    // Approval shows the same fingerprint as the new device, and needs a yes.
    let (_, _, shown) = web4(&b, &["device", "link-request"]);
    let fp = shown.lines().next().unwrap().rsplit(' ').next().unwrap().to_owned();
    let (approved, out, question) = web4(&a, &["device", "approve", request.trim()]);
    assert!(!approved && out.is_empty(), "no answer on standard input means no");
    assert!(question.contains(&fp) && question.contains("phone") && question.contains("NEW"));

    let answer = ok(&a, &["device", "approve", request.trim(), "--yes"]);
    assert!(answer.starts_with("w4cert1"));
    // A damaged answer, and one for another device, are refused.
    let mut bad = answer.trim().to_owned().into_bytes();
    bad[3000] = if bad[3000] == b'q' { b'p' } else { b'q' };
    let bad = String::from_utf8(bad).unwrap();
    assert!(fails(&b, &["device", "link-finish", &bad]).contains("damaged"));
    let other = dir.join("other");
    ok(&other, &["device", "link-request"]);
    assert!(fails(&other, &["device", "link-finish", answer.trim()]).contains("different device"));
    assert_eq!(ok(&b, &["device", "link-finish", answer.trim()]), id);
    assert_eq!(ok(&b, &["id"]), id);

    // Both post; after a sync both posts are under the one identity.
    ok(&a, &["post", "from the laptop"]);
    ok(&b, &["post", "from the phone"]);
    let server = Server::start(&a);
    assert!(ok(&b, &["sync", "--peer", &server.addr]).contains("sent 1, received 1"));
    for home in [&a, &b] {
        let feed = ok(home, &["feed"]);
        assert!(feed.contains("from the laptop") && feed.contains("from the phone"), "{feed}");
        assert_eq!(feed.matches("you ").count(), 2, "{feed}");
        assert_eq!(feed.matches("verified").count(), 2, "{feed}");
    }
    let list = ok(&a, &["device", "list"]);
    assert_eq!(list.lines().count(), 2, "{list}");
    assert!(list.contains("phone") && list.contains(&fp));

    // The linked device holds no identity keys and cannot certify anything.
    let third = ok(&dir.join("c"), &["device", "link-request", "--name", "third"]);
    assert!(fails(&b, &["device", "approve", third.trim(), "--yes"]).contains("identity keys"));
    assert!(fails(&b, &["device", "renew", "laptop"]).contains("identity keys"));

    // Renewal with the same strings continues the same chain.
    let renewal = ok(&b, &["device", "renew"]);
    assert_eq!(renewal, request, "same key, same name");
    let (_, again, question) = web4(&a, &["device", "approve", renewal.trim(), "--yes"]);
    assert!(question.contains("renew this device"), "{question}");
    assert_eq!(ok(&b, &["device", "link-finish", again.trim()]), id);
    ok(&b, &["post", "after renewal"]);
    assert!(ok(&b, &["sync", "--peer", &server.addr]).contains("sent 1, received 0"));
    assert_eq!(ok(&a, &["device", "list"]).lines().count(), 2, "still two devices");
    // The primary can also renew by name; the certificate travels by sync.
    ok(&a, &["device", "renew", "phone"]);
    ok(&a, &["device", "renew", &fp]);
    ok(&b, &["sync", "--peer", &server.addr]);
    assert!(ok(&a, &["device", "renew"]).contains("renewed until"));

    // Automatic renewal is a switch on the primary device.
    assert!(ok(&a, &["device", "list"]).contains("auto-renew on"));
    assert!(ok(&a, &["device", "auto-renew", "phone", "off"]).contains("off"));
    assert!(ok(&a, &["identity", "status"]).contains("auto-renew off"));
    ok(&a, &["device", "auto-renew", &fp, "on"]);
    assert!(ok(&a, &["device", "list"]).contains("auto-renew on"));
    assert!(fails(&a, &["device", "auto-renew", "laptop", "off"]).contains("always renews"));
    assert!(fails(&a, &["device", "auto-renew", "phone", "maybe"]).contains("possible values"));
    assert!(fails(&b, &["device", "auto-renew", "phone", "on"]).contains("identity keys"));
    assert!(!ok(&b, &["device", "list"]).contains("auto-renew"), "only the primary knows");

    // An answer from a different identity does not re-link a linked device.
    let stranger = dir.join("stranger");
    ok(&stranger, &["init"]);
    let hijack = ok(&stranger, &["device", "approve", request.trim(), "--yes"]);
    assert!(fails(&b, &["device", "link-finish", hijack.trim()]).contains("different identity"));
    assert!(fails(&a, &["device", "link-request"]).contains("own identity"));

    drop(server);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn link_strings_from_standard_input() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let dir = temp_dir("stdin");
    let (a, b) = (dir.join("a"), dir.join("b"));
    ok(&a, &["init"]);
    let pipe = |home: &Path, args: &[&str], input: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_web4"))
            .arg("--home")
            .arg(home)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    let request = ok(&b, &["device", "link-request"]);
    let answer = pipe(&a, &["device", "approve", "-", "--yes"], &request);
    pipe(&b, &["device", "link-finish", "-"], &answer);
    assert_eq!(ok(&a, &["id"]), ok(&b, &["id"]));
    // Linking again with the helper used above works for a third device.
    link(&a, &dir.join("c"), "third");
    assert_eq!(ok(&a, &["device", "list"]).lines().count(), 3);
    std::fs::remove_dir_all(&dir).unwrap();
}
