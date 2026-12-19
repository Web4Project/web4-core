//! Key rotation and revocation with the real `web4` binary.

mod common;
use common::{fails, ok, temp_dir};

#[test]
fn rotate_replaces_the_keys_and_survives_an_interruption() {
    let dir = temp_dir("rotate");
    let a = dir.join("a");
    let id = ok(&a, &["init", "--name", "laptop"]);
    let path = a.join("next-identity.key");
    let staged = a.join("next-identity.key.new");
    let first = std::fs::read(&path).unwrap();

    assert_eq!(ok(&a, &["identity", "rotate"]), "rotated to key event 1\n");
    let second = std::fs::read(&path).unwrap();
    assert_ne!(first, second, "the next keys are replaced");
    assert!(!staged.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(ok(&a, &["id"]), id, "the identity ID never changes");
    ok(&a, &["post", "after rotation"]);

    // Used keys are refused, and refusing changes nothing.
    std::fs::write(&path, &first).unwrap();
    assert!(fails(&a, &["identity", "rotate"]).contains("next keys"));
    assert!(ok(&a, &["identity", "status"]).contains("key event:    1"));
    std::fs::remove_file(&path).unwrap();
    assert!(fails(&a, &["identity", "rotate"]).contains("cannot read"));

    // The keys can live elsewhere, e.g. on a USB stick; the new ones go there too.
    let usb = dir.join("usb.key");
    std::fs::write(&usb, &second).unwrap();
    ok(&a, &["identity", "rotate", "--next-key", usb.to_str().unwrap()]);
    let third = std::fs::read(&usb).unwrap();
    assert_ne!(second, third);

    // Power lost after the rotation was stored but before the new file was moved
    // into place: the old file is still there, the right keys are in `.new`.
    std::fs::write(&path, &second).unwrap();
    std::fs::write(&staged, &third).unwrap();
    assert_eq!(ok(&a, &["identity", "rotate"]), "rotated to key event 3\n");
    // Power lost before it was stored: `.new` holds keys nobody refers to.
    std::fs::write(&staged, &first).unwrap();
    assert_eq!(ok(&a, &["identity", "rotate"]), "rotated to key event 4\n");
    assert!(!staged.exists());
    assert!(ok(&a, &["feed"]).contains("verified"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The milestone 2 demo from the roadmap, with a pretended clock.
#[cfg(feature = "test-tools")]
#[test]
fn milestone_2_demo() {
    use common::{Server, web4_at};
    use std::path::Path;
    const T0: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;
    let run = |t: u64, home: &Path, args: &[&str]| -> String {
        let (success, out, err) = web4_at(Some(T0 + t), home, args);
        assert!(success, "web4 {args:?} failed:\n{out}\n{err}");
        out
    };
    let refused = |t: u64, home: &Path, args: &[&str]| -> String {
        let (success, out, err) = web4_at(Some(T0 + t), home, args);
        assert!(!success, "web4 {args:?} should have failed:\n{out}");
        err
    };
    let dir = temp_dir("m2");
    let (a, b, c) = (dir.join("a"), dir.join("b"), dir.join("c"));

    // 1. Link B to A's identity. C is a friend with an identity of their own.
    let id = run(0, &a, &["init", "--name", "laptop"]);
    run(0, &c, &["init", "--name", "friend"]);
    let request = run(0, &b, &["device", "link-request", "--name", "phone"]);
    let answer = run(0, &a, &["device", "approve", request.trim(), "--yes"]);
    assert_eq!(run(0, &b, &["device", "link-finish", answer.trim()]), id);

    // 2. Both post; every feed shows both posts under one identity.
    let server = Server::start(&a);
    let sync = |t: u64, home: &Path| run(t, home, &["sync", "--peer", &server.addr]);
    run(60, &a, &["post", "one from laptop"]);
    run(61, &b, &["post", "one from phone"]);
    sync(62, &b);
    sync(63, &c);
    let feed = run(64, &c, &["feed"]);
    assert!(feed.contains("one from laptop") && feed.contains("one from phone"), "{feed}");
    let authors: std::collections::BTreeSet<_> =
        feed.lines().map(|l| l.split_whitespace().nth(3).unwrap()).collect();
    assert_eq!(authors.len(), 1, "{feed}");

    // 3. Rotate. Both keep posting; B's certificate is renewed under the new keys
    // by itself when it syncs with the primary.
    // The primary's server is already running and has to notice the new keys.
    let on_time = Server::start_at(Some(T0 + 105), &a);
    run(100, &a, &["identity", "rotate"]);
    run(101, &b, &["post", "two from phone"]);
    let status = run(102, &a, &["identity", "status"]);
    assert!(status.contains("key event:    1") && status.contains("earlier identity keys"));
    run(104, &a, &["post", "two from laptop"]);
    let out = run(105, &b, &["sync", "--peer", &on_time.addr]);
    assert!(out.contains("certificate was renewed until"), "{out}");
    drop(on_time);
    assert!(run(106, &a, &["device", "list"]).contains("last auto-renewed"));
    sync(106, &c);
    for home in [&a, &b] {
        let status = run(107, home, &["identity", "status"]);
        assert!(status.contains("key event:    1"), "{status}");
        assert!(!status.contains("earlier identity keys"), "{status}");
    }
    assert_eq!(run(108, &c, &["feed"]).matches("verified").count(), 4);

    // 4. Revoke B. Its later posts are refused everywhere, older ones remain.
    assert!(refused(200, &a, &["device", "revoke", "laptop"]).contains("you are using"));
    assert!(refused(200, &b, &["device", "revoke", "phone"]).contains("identity keys"));
    assert!(refused(200, &a, &["device", "revoke", "nobody"]).contains("no device"));
    run(200, &a, &["device", "revoke", "phone", "--reason", "lost"]);
    run(200, &a, &["identity", "rotate"]); // in the same second: keeps the revocation
    assert!(refused(201, &a, &["device", "revoke", "phone"]).contains("already revoked"));
    run(210, &b, &["post", "three from phone"]); // B has not heard yet
    let thief = Server::start(&b);
    let (_, out, _) = web4_at(Some(T0 + 211), &a, &["sync", "--peer", &thief.addr]);
    assert!(out.contains("received 0") && out.contains("REJECTED 1"), "{out}");
    sync(212, &c);
    run(213, &c, &["sync", "--peer", &thief.addr]);
    for home in [&a, &b, &c] {
        let feed = run(214, home, &["feed"]);
        assert!(feed.contains("two from phone") && !feed.contains("three"), "{feed}");
    }
    assert!(refused(215, &b, &["post", "four"]).contains("revoked"));
    assert!(refused(216, &a, &["device", "approve", request.trim(), "--yes"]).contains("revoked"));
    assert!(refused(216, &a, &["device", "auto-renew", "phone", "on"]).contains("revoked"));
    assert!(run(217, &a, &["identity", "status"]).contains("REVOKED"));

    // 5. A certificate that lapses stops a device until it is renewed by hand.
    let d = dir.join("d");
    let request = run(300, &d, &["device", "link-request", "--name", "tablet"]);
    let answer = run(300, &a, &["device", "approve", request.trim(), "--yes"]);
    run(300, &d, &["device", "link-finish", answer.trim()]);
    run(301, &d, &["post", "from tablet"]);
    let later = 15 * DAY;
    assert!(refused(later, &d, &["post", "too late"]).contains("device renew"));
    let late = refused(later, &d, &["device", "link-finish", answer.trim()]);
    assert!(late.contains("expired"), "{late}");
    let on_time = Server::start_at(Some(T0 + later), &a);
    run(later, &d, &["sync", "--peer", &on_time.addr]);
    assert!(refused(later, &d, &["post", "still too late"]).contains("device renew"));
    let request = run(later, &d, &["device", "renew"]);
    let answer = run(later, &a, &["device", "approve", request.trim(), "--yes"]);
    run(later, &d, &["device", "link-finish", answer.trim()]);
    run(later + 1, &d, &["post", "renewed tablet"]);

    // Seen in time it renews by itself, unless that is switched off. Here the
    // primary device is the one that connects, and prints the renewal.
    run(later, &a, &["device", "auto-renew", "tablet", "off"]);
    let tablet = Server::start_at(Some(T0 + later + 8 * DAY), &d);
    let connect = || run(later + 8 * DAY, &a, &["sync", "--peer", &tablet.addr]);
    assert!(connect().contains("refused to renew"));
    run(later, &a, &["device", "auto-renew", "tablet", "on"]);
    assert!(connect().contains("renewed the certificate of \"tablet\""));
    assert!(!connect().contains("renew"), "once is enough");
    drop((on_time, tablet));
    run(later + 15 * DAY, &d, &["post", "tablet, much later"]);
    sync(later + 2, &d);
    let feed = run(later + 3, &a, &["feed"]);
    assert!(feed.contains("from tablet") && feed.contains("renewed tablet"), "{feed}");
    assert!(!feed.contains("REJECTED"), "{feed}");

    drop((server, thief));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Someone else has the next identity keys and rotates first.
#[test]
fn stolen_next_keys_are_noticed() {
    use common::{Server, web4};
    let dir = temp_dir("stolen");
    let (a, thief) = (dir.join("a"), dir.join("thief"));
    ok(&a, &["init"]);
    ok(&a, &["post", "hello"]);
    // The thief has a full copy of the data directory.
    std::fs::create_dir(&thief).unwrap();
    for f in std::fs::read_dir(&a).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), thief.join(f.file_name())).unwrap();
    }
    ok(&thief, &["identity", "rotate"]);
    ok(&a, &["identity", "rotate"]);
    let server = Server::start(&thief);
    let (success, _, err) = web4(&a, &["sync", "--peer", &server.addr]);
    assert!(success && err.contains("compromised"), "{err}");
    let status = ok(&a, &["identity", "status"]);
    assert!(status.contains("compromised:  YES") && status.contains("disputed"), "{status}");
    assert!(fails(&a, &["identity", "rotate"]).contains("compromised"));
    assert!(ok(&a, &["feed"]).contains("hello"), "older posts stay");
    drop(server);
    std::fs::remove_dir_all(&dir).unwrap();
}
