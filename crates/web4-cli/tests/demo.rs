//! Milestone 1 demo, run end to end with the real `web4` binary: two nodes with
//! separate data directories on this machine, syncing over TCP on loopback.
//! (mDNS is skipped here so the test also passes where multicast is blocked;
//! `web4-net` has its own discovery test.)

mod common;
use common::{Server, ok, temp_dir, web4};

#[test]
fn milestone_1_demo() {
    let dir = temp_dir("demo");
    let (a, b) = (dir.join("a"), dir.join("b"));

    // 1-2. init + post on each node.
    let id_a = ok(&a, &["init", "--name", "node-a"]).trim().to_owned();
    let id_b = ok(&b, &["init", "--name", "node-b"]).trim().to_owned();
    assert!(id_a.starts_with("w4id1") && id_b.starts_with("w4id1") && id_a != id_b);
    assert_eq!(ok(&a, &["id"]).trim(), id_a);
    assert!(!web4(&a, &["init"]).0, "second init must fail");
    ok(&a, &["post", "hello from A"]);
    ok(&b, &["post", "hello from B"]);

    let server = Server::start(&b);
    let peer = server.addr.clone();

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
