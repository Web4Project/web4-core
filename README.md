# web4-core

The Rust core of **Web4**: identity, signed events, local storage, sync and the
`web4` command-line program.

What Web4 is and how it must work is defined in the Control-Center repository:

- Spec: [`Web4Project/Control-Center` → `docs/spec-v2.md`](https://github.com/Web4Project/Control-Center/blob/main/docs/spec-v2.md)
- Roadmap: [`docs/roadmap.md`](https://github.com/Web4Project/Control-Center/blob/main/docs/roadmap.md)
- Decisions and approved crates: [`docs/decisions.md`](https://github.com/Web4Project/Control-Center/blob/main/docs/decisions.md)

## Crates

| Crate | What it does |
|---|---|
| `web4-crypto` | Small, safe wrapper around the approved cryptography crates |
| `web4-core` | Identities, device certificates, events, storage, sync logic |
| `web4-net` | Transports (milestone 1: LAN discovery + TCP) |
| `web4-cli` | The `web4` binary |

## Building

```sh
cargo build
cargo test
cargo run -p web4-cli -- --help
```

CI runs `cargo fmt --check`, plus `cargo clippy --all-targets -- -D warnings` and
`cargo test`, each with and without `--all-features`.

## Milestone 1 demo

Two devices on one Wi-Fi network, internet unplugged. On each:

```sh
web4 init --name laptop-a          # prints your w4id1… identity
web4 post "hello from A"
```

On device B, stay online so A can find it:

```sh
web4 serve                         # advertises _web4._tcp on the LAN, port 47470
```

On device A:

```sh
web4 peers                         # lists B
web4 sync                          # finds B over mDNS and exchanges posts
web4 feed                          # both posts, "verified"
```

If multicast is blocked on the network, use `web4 sync --peer <B's IP>:47470`.
Allow TCP port 47470 and UDP 5353 (mDNS) through the firewall on B.

Tampering check (step 5): build with `--features test-tools` to get the hidden
`web4 debug-tamper` command, which corrupts the newest stored post; `web4 feed`
then shows it as `REJECTED`. Release builds don't include it.

Several nodes can run on one machine with `--home DIR` (or `WEB4_HOME`).
`cargo test` runs the whole demo with two nodes on loopback.

## Several devices, one identity

The device that ran `web4 init` is the **primary**: it holds the identity keys and
signs a certificate for every other device. Nothing here needs a network.

```sh
web4 device link-request --name phone   # new device: prints w4link1…
web4 device approve w4link1…            # primary: compare fingerprints; prints w4cert1…
web4 device link-finish w4cert1…        # new device: ready to post
web4 device list
```

Certificates last 14 days. A linked device renews its own by itself when it syncs
with the primary and less than 7 days are left, or the identity keys were rotated.
The primary prints every such renewal, and `web4 device list` shows the last one.

A device whose certificate has already expired must be approved by hand again:
`web4 device renew` on it prints a new request. `web4 device auto-renew phone off`
(on the primary) makes that the rule for one device.

`w4cert1…` strings are long (about 14,000 characters). Use `-` in place of the
string to read it from a file or pipe: `web4 device link-finish - < answer.txt`.

## Rotating keys and revoking devices

On the primary device:

```sh
web4 identity status                          # keys, devices, warnings
web4 device revoke phone --reason lost        # refuse the phone's posts from now on
web4 identity rotate                          # replace the identity keys
```

`rotate` uses the keys in `next-identity.key` and then overwrites that file with new
ones. Keep the file offline (`--next-key /media/usb/next-identity.key`): whoever
has it can take over the identity. Other nodes learn of both changes by syncing.

After a rotation the old keys cannot sign anything new. Someone who stole them can
still backdate a certificate to before the rotation, but no certificate is accepted
for longer than 30 days.

The milestone 2 demo runs all of this on one machine with a simulated clock:

```sh
cargo build -p web4-cli --features test-tools
tools/m2-demo.sh
```

## License

[GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`).
