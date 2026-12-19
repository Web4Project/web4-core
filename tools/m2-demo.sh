#!/usr/bin/env bash
# Milestone 2 demo (Control-Center docs/roadmap.md): several devices under one
# identity, key rotation, revocation and expiry.
#
# Runs on one machine: each device is a separate --home directory, and they sync
# over loopback. Time is simulated, so nothing waits and the real clock is not
# touched. Needs a build with the test tools:
#
#   cargo build -p web4-cli --features test-tools
#   tools/m2-demo.sh [path/to/web4]
set -euo pipefail

cd "$(dirname "$0")/.."
WEB4=$(realpath "${1:-${CARGO_TARGET_DIR:-target}/debug/web4}")
DIR=$(mktemp -d)
SERVERS=()
cleanup() {
  for pid in "${SERVERS[@]}"; do kill "$pid" 2>/dev/null || true; done
  rm -r "$DIR"
}
trap cleanup EXIT

NOW=1800000000 # 2027-01-15 08:00 UTC
DAY=86400
title() { printf '\n== %s\n' "$*"; }
fail() { echo "DEMO FAILED: $*" >&2; exit 1; }
short() { sed -E 's/(w4(link|cert)1.{12})[a-z0-9]{20,}/\1…/g'; }
# on DEVICE ARGS…: run web4 there one simulated minute later; keeps stdout in $OUT.
on() {
  local device=$1 code=0; shift
  NOW=$((NOW + 60))
  printf '%s $ web4 %s\n' "$device" "$*" | short
  OUT=$(WEB4_TEST_NOW=$NOW "$WEB4" --home "$DIR/$device" "$@" 2>"$DIR/err" </dev/null) || code=$?
  { [[ -z $OUT ]] || echo "$OUT"; cat "$DIR/err"; } | short | sed 's/^/    /'
  return $code
}
refused() { if on "$@"; then fail "should have been refused: $*"; fi; }
shows() { grep -qF -- "$1" <<<"$OUT" || fail "expected \"$1\""; }
hides() { if grep -qF -- "$1" <<<"$OUT"; then fail "did not expect \"$1\""; fi; }
# serve DEVICE: answer syncs in the background, at the simulated time of the start;
# sets $ADDR.
serve() {
  local log=$DIR/$1-$NOW.log
  WEB4_TEST_NOW=$NOW "$WEB4" --home "$DIR/$1" serve --port 0 --no-mdns >"$log" 2>&1 &
  SERVERS+=($!)
  for _ in $(seq 100); do
    ADDR=$(sed -nE 's/.* on port ([0-9]+)$/127.0.0.1:\1/p' "$log")
    [[ -n $ADDR ]] && return
    sleep 0.05
  done
  fail "$1 did not start serving"
}

title "1. Link a phone to the laptop's identity"
on laptop init --name laptop
on friend init --name friend
on phone device link-request --name phone; REQUEST=$OUT
on laptop device approve "$REQUEST" --yes; ANSWER=$OUT
on phone device link-finish "$ANSWER"
serve laptop; LAPTOP=$ADDR

title "2. Both post; a friend sees both posts under one identity"
on laptop post "hello from the laptop"
on phone post "hello from the phone"
on phone sync --peer "$LAPTOP"
on friend sync --peer "$LAPTOP"
on friend feed; shows "from the laptop"; shows "from the phone"
[[ $(awk '{print $4}' <<<"$OUT" | sort -u | wc -l) == 1 ]] || fail "more than one author"

title "3. Rotate the identity keys; both keep posting"
on laptop identity rotate
on phone post "phone, after the rotation"
on laptop post "laptop, after the rotation"
on phone sync --peer "$LAPTOP"; shows "certificate was renewed"
on phone identity status; shows "key event:    1"; hides "earlier identity keys"
on friend sync --peer "$LAPTOP"
on friend feed; [[ $(grep -c verified <<<"$OUT") == 4 ]] || fail "expected 4 verified posts"

title "4. The phone is lost: revoke it"
on laptop device revoke phone --reason lost
on phone post "posted by the thief"
serve phone; PHONE=$ADDR
on laptop sync --peer "$PHONE"; shows "REJECTED 1"
on friend sync --peer "$LAPTOP"
on friend sync --peer "$PHONE"
for device in laptop friend phone; do
  on $device feed; shows "phone, after the rotation"; hides "thief"
done
refused phone post "once more"

title "5. A tablet renews by itself, until it stays away too long"
on tablet device link-request --name tablet; REQUEST=$OUT
on laptop device approve "$REQUEST" --yes; ANSWER=$OUT
on tablet device link-finish "$ANSWER"
on tablet post "hello from the tablet"
NOW=$((NOW + 8 * DAY)); echo "... 8 days pass ..."
serve laptop; LAPTOP=$ADDR
on tablet sync --peer "$LAPTOP"; shows "certificate was renewed"
on laptop device list; shows "last auto-renewed"
NOW=$((NOW + 15 * DAY)); echo "... 15 days pass ..."
serve laptop; LAPTOP=$ADDR
on tablet sync --peer "$LAPTOP"; hides "renewed"
refused tablet post "too late"
on tablet device renew; REQUEST=$OUT
on laptop device approve "$REQUEST" --yes; ANSWER=$OUT
on tablet device link-finish "$ANSWER"
on tablet post "the tablet is back"
on tablet sync --peer "$LAPTOP"
on laptop feed; shows "hello from the tablet"; shows "the tablet is back"; hides "REJECTED"
on laptop identity status; shows "REVOKED"

title "PASS: milestone 2 demo"
