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

CI runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test`.

## License

[GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`).
