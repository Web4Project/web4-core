#!/usr/bin/env bash
# offline-lan-demo.sh — milestone 1 demo between two simulated devices with no
# internet, on one Linux machine, without root.
#
# Builds an isolated network (unprivileged user + network namespaces): two
# "devices", each in its own network namespace with its own IP address, joined
# by a virtual Ethernet cable. There is no route to the internet and no DNS.
# Each device runs `web4` with its own data directory. Discovery uses real mDNS
# multicast over the virtual cable.
#
# Needs Linux with unprivileged user namespaces (most desktop distros; some
# CI runners block them), plus `ip`, `unshare` and `nsenter`.
#
# Usage: cargo build --release -p web4-cli
#        tools/offline-lan-demo.sh [path/to/web4]
#        (default: $CARGO_TARGET_DIR or ./target, release build)

set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WEB4="$(realpath "${1:-${CARGO_TARGET_DIR:-$REPO/target}/release/web4}")"
[[ -x "$WEB4" ]] || { echo "web4 binary not found at $WEB4 (build with: cargo build --release -p web4-cli)"; exit 1; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/web4-offline.XXXXXX")"

if [[ "${INSIDE:-}" != 1 ]]; then
  # Re-run ourselves as "root" of a fresh user namespace with a fresh, empty
  # network namespace (only a down loopback: no internet at all).
  exec env INSIDE=1 WORK="$WORK" unshare --user --map-root-user --net --fork "$(realpath "$0")" "$WEB4"
fi
WORK="${WORK:?}"

# Two devices: each a process holding its own network namespace.
unshare --net sleep infinity & PA=$!
unshare --net sleep infinity & PB=$!
trap 'kill $PA $PB 2>/dev/null || true' EXIT
sleep 0.2

ip link add veth-a type veth peer name veth-b
ip link set veth-a netns "$PA"
ip link set veth-b netns "$PB"
in_a() { nsenter -t "$PA" -n "$@"; }
in_b() { nsenter -t "$PB" -n "$@"; }
in_a ip link set lo up; in_a ip addr add 192.168.77.1/24 dev veth-a; in_a ip link set veth-a up
in_b ip link set lo up; in_b ip addr add 192.168.77.2/24 dev veth-b; in_b ip link set veth-b up
# Multicast (mDNS) goes out of the only real interface.
in_a ip route add 224.0.0.0/4 dev veth-a
in_b ip route add 224.0.0.0/4 dev veth-b
sleep 1 # let the links come up (IPv6 DAD etc.)

say() { printf '\n== %s\n' "$*"; }
say "device A network (no default route = no internet)"; in_a ip -br addr; in_a ip route
say "device A cannot reach the internet"
if in_a timeout 3 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null; then echo "UNEXPECTED: internet reachable"; exit 1; else echo "ok: no route to 1.1.1.1"; fi

A="$WORK/a"; B="$WORK/b"
say "A: init + post"; in_a "$WEB4" --home "$A" init --name device-a; in_a "$WEB4" --home "$A" post "hello from A"
say "B: init + post"; in_b "$WEB4" --home "$B" init --name device-b; in_b "$WEB4" --home "$B" post "hello from B"

say "B: serve (advertises over mDNS)"
in_b "$WEB4" --home "$B" serve > "$WORK/b-serve.log" 2>&1 & SERVE=$!
trap 'kill $SERVE $PA $PB 2>/dev/null || true' EXIT
sleep 1.5; head -1 "$WORK/b-serve.log"

say "A: peers";            in_a "$WEB4" --home "$A" peers --wait 3
say "A: sync (via mDNS)";  in_a "$WEB4" --home "$A" sync --wait 3
say "A: feed";             in_a "$WEB4" --home "$A" feed
say "B: feed";             in_b "$WEB4" --home "$B" feed
say "A: post again + sync"; in_a "$WEB4" --home "$A" post "second from A"; in_a "$WEB4" --home "$A" sync --wait 3
say "A: sync again (nothing to move)"; in_a "$WEB4" --home "$A" sync --wait 3
say "B: feed";             in_b "$WEB4" --home "$B" feed
say "B serve log";         cat "$WORK/b-serve.log"

fails=0
[[ $(in_a "$WEB4" --home "$A" feed | grep -c verified) == 3 ]] || { echo "FAIL: A should show 3 verified posts"; fails=1; }
[[ $(in_b "$WEB4" --home "$B" feed | grep -c verified) == 3 ]] || { echo "FAIL: B should show 3 verified posts"; fails=1; }
(( fails == 0 )) && say "PASS: two isolated devices, no internet, discovered each other and synced"
exit $fails
