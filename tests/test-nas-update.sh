#!/usr/bin/env bash
# Fast deterministic unit test for nas-update's 2-retry backoff & quarantine
# state machine. Exercises the real built nas-update binary against a local
# bare git repo and fake switch-to-configuration / nas-health-check stubs.
set -euo pipefail

NAS_UPDATE_BIN="${1:?usage: test-nas-update.sh /path/to/nas-update}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export TMPDIR="$work/tmp"
mkdir -p "$TMPDIR" "$work/state" "$work/repo.git" "$work/src"

git init --bare --quiet "$work/repo.git"
git -C "$work/src" init --quiet -b release
git -C "$work/src" config user.email "test@ahara.local"
git -C "$work/src" config user.name "Test"
mkdir -p "$work/src/hosts/nas"
echo '{}' > "$work/src/hosts/nas/machine-values.json"
echo "v1" > "$work/src/version"
git -C "$work/src" add .
git -C "$work/src" commit --quiet -m "release v1"
git -C "$work/src" push --quiet "$work/repo.git" release

machine="$work/machine-values.json"
echo '{"hostId":"12345678"}' > "$machine"

# Fake prev and next system profiles
mk_system() {
  local dir="$1" switch_rc="$2" health_rc="$3"
  mkdir -p "$dir/bin" "$dir/sw/bin"
  cat > "$dir/bin/switch-to-configuration" <<EOF
#!/usr/bin/env bash
echo "\$(basename "$dir"):\$1" >> "$work/switch.log"
exit $switch_rc
EOF
  cat > "$dir/sw/bin/nas-health-check" <<EOF
#!/usr/bin/env bash
echo "\$(basename "$dir"):health" >> "$work/switch.log"
exit $health_rc
EOF
  chmod +x "$dir/bin/switch-to-configuration" "$dir/sw/bin/nas-health-check"
}

mk_system "$work/sys-prev" 0 0
mk_system "$work/sys-bad-health" 0 1
mk_system "$work/sys-bad-switch" 4 0
mk_system "$work/sys-good" 0 0

build_stub="$work/build-stub.sh"
cat > "$build_stub" <<'EOF'
#!/usr/bin/env bash
cat "$BUILD_TARGET_FILE"
EOF
chmod +x "$build_stub"
export BUILD_TARGET_FILE="$work/build-target"

export NAS_UPDATE_STATE_DIR="$work/state"
export NAS_UPDATE_MACHINE_VALUES="$machine"
export NAS_UPDATE_REPO_URL="file://$work/repo.git"
export NAS_UPDATE_PREV_SYSTEM="$work/sys-prev"
export NAS_UPDATE_BUILD_CMD="$build_stub"

run_update() {
  local now="$1"
  NAS_UPDATE_NOW="$now" "$NAS_UPDATE_BIN"
}

assert_json() {
  local field="$1" expected="$2"
  local actual
  actual=$(jq -r ".$field" "$work/state/status.json")
  if [ "$actual" != "$expected" ]; then
    echo "FAIL: status.json .$field expected '$expected', got '$actual'" >&2
    cat "$work/state/status.json" >&2
    exit 1
  fi
}

# 1. Attempt 1 fails health check -> rolls back, sets 5m backoff (T=1000 -> 1300)
echo "$work/sys-bad-health" > "$BUILD_TARGET_FILE"
if run_update 1000; then
  echo "FAIL: attempt 1 should have exited non-zero" >&2
  exit 1
fi
assert_json status "rolled_back"
assert_json rollbacks "1"
assert_json attempts "1"
assert_json quarantined "0"
grep -q "sys-prev:test" "$work/switch.log"

# 2. Re-run at T=1060 (inside 5m backoff) -> skips build/switch, exits 0
: > "$work/switch.log"
out=$(run_update 1060)
echo "$out" | grep -q "in retry backoff"
test ! -s "$work/switch.log"

# 3. Retry 1 at T=1305 fails activation -> rolls back, sets 15m backoff (1305 -> 2205)
echo "$work/sys-bad-switch" > "$BUILD_TARGET_FILE"
if run_update 1305; then
  echo "FAIL: retry 1 should have exited non-zero" >&2
  exit 1
fi
assert_json status "rolled_back"
assert_json rollbacks "2"
assert_json attempts "2"
assert_json quarantined "0"

# 4. Re-run at T=1800 (inside 15m backoff) -> skips build/switch, exits 0
: > "$work/switch.log"
out=$(run_update 1800)
echo "$out" | grep -q "in retry backoff"
test ! -s "$work/switch.log"

# 5. Retry 2 (final) at T=2210 fails -> quarantines SHA
if run_update 2210; then
  echo "FAIL: retry 2 should have exited non-zero" >&2
  exit 1
fi
assert_json status "quarantined"
assert_json rollbacks "3"
assert_json attempts "3"
assert_json quarantined "1"

# 6. Re-run far in the future (T=99999) -> stays quarantined, never switches
: > "$work/switch.log"
out=$(run_update 99999)
echo "$out" | grep -q "quarantined"
test ! -s "$work/switch.log"

# 7. New release SHA lands -> immediately breaks quarantine and deploys cleanly
echo "v2" > "$work/src/version"
git -C "$work/src" add version
git -C "$work/src" commit --quiet -m "release v2"
git -C "$work/src" push --quiet "$work/repo.git" release

echo "$work/sys-good" > "$BUILD_TARGET_FILE"
run_update 2215
assert_json status "ok"
assert_json rollbacks "3"
assert_json attempts "0"
assert_json quarantined "0"
test ! -e "$work/state/failed"
grep -q "sys-good:boot" "$work/switch.log"

echo "PASS: nas-update 2-retry backoff, quarantine, and new-release recovery verified."
