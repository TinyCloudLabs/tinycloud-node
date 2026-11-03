#!/usr/bin/env bash
set -euo pipefail
umask 077

runner="$(cd -- "$(dirname -- "$0")" && pwd -P)/nodes.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
state="$tmp/state"
node="$state/nodes/candidate-box"
data="$node/data"
config="$node/config/tinycloud.toml"
bin_dir="$tmp/bin"
fake_node="$bin_dir/tinycloud"
marker="$tmp/child-environment"
output="$tmp/start.out"
unset FAKE_STAT_PATH FAKE_STAT_VALUE || true

mkdir -m 700 "$bin_dir"
cat > "$bin_dir/ss" <<'SH'
#!/bin/sh
exit 0
SH
cat > "$bin_dir/curl" <<'SH'
#!/bin/sh
exit 22
SH
cat > "$bin_dir/stat" <<'SH'
#!/bin/sh
last=
for arg do last=$arg; done
if [ -n "${FAKE_STAT_PATH:-}" ] && [ "$last" = "$FAKE_STAT_PATH" ]; then
  printf '%s\n' "${FAKE_STAT_VALUE:-99999:700}"
  exit 0
fi
exec /usr/bin/stat "$@"
SH
cat > "$fake_node" <<EOF
#!/bin/sh
if /usr/bin/env | /usr/bin/grep -Eq '^(TINYCLOUD_|ROCKET_)'; then
  printf '%s\n' 'overrides inherited' > '$marker'
else
  printf '%s\n' 'clean environment' > '$marker'
fi
exit 0
EOF
chmod 700 "$bin_dir/ss" "$bin_dir/curl" "$bin_dir/stat" "$fake_node"

write_config() {
  local address="$1" port="$2" fixture_secret
  fixture_secret="$(printf '%064d' 0)"
  printf '%s\n' \
    '[global]' \
    "address = \"$address\"" \
    "port = $port" \
    '' \
    '[global.storage]' \
    "datadir = \"$data\"" \
    '' \
    '[global.storage.blocks]' \
    'type = "Local"' \
    '' \
    '[global.keys]' \
    'type = "Static"' \
    "secret = \"$fixture_secret\"" \
    '' \
    '[global.spaces]' \
    'registry_v2 = "http://127.0.0.1:48100"' > "$config"
  chmod 600 "$config"
}

setup_fixture() {
  local path
  rm -rf "$state"
  for path in "$state" "$state/nodes" "$node" "$data" "$node/config" "$node/run" "$node/logs"; do
    mkdir -p "$path"
    chmod 700 "$path"
  done
  write_config 127.0.0.1 48101
  rm -f "$marker" "$output"
}

expect_rejection() {
  local name="$1" message="$2"
  shift 2
  rm -f "$marker"
  if /usr/bin/env \
    PATH="$bin_dir:/usr/bin:/bin" HOME="$tmp" \
    TC2481_STATE_DIR="$state" TC2481_LAB_MANIFEST="$tmp/manifest.json" \
    TINYCLOUD_BIN="$fake_node" "$@" \
    "$runner" start candidate-box > "$output" 2>&1; then
    printf 'FAIL: %s was accepted\n' "$name" >&2
    exit 1
  fi
  /usr/bin/grep -Fq "$message" "$output" || {
    printf 'FAIL: %s did not fail at its preflight check\n' "$name" >&2
    exit 1
  }
  [[ ! -e "$marker" ]] || {
    printf 'FAIL: %s launched the candidate\n' "$name" >&2
    exit 1
  }
  printf 'PASS: %s\n' "$name"
}

setup_fixture
chmod 644 "$config"
expect_rejection 'relaxed config mode' 'Unexpected owner, mode, or path'
[[ "$(/usr/bin/stat -c '%a' "$config")" == 644 ]]

setup_fixture
mv "$config" "$config.saved"
ln -s "$config.saved" "$config"
expect_rejection 'symlink config' 'non-symlink regular file'
[[ -L "$config" && -f "$config.saved" ]]

setup_fixture
expect_rejection 'wrong config owner' 'Unexpected owner, mode, or path' \
  "FAKE_STAT_PATH=$config" 'FAKE_STAT_VALUE=99999:600'

setup_fixture
chmod 750 "$data"
expect_rejection 'non-private data directory' 'Unexpected owner or mode'
[[ "$(/usr/bin/stat -c '%a' "$data")" == 750 ]]

setup_fixture
expect_rejection 'wrong data-directory owner' 'Unexpected owner or mode' \
  "FAKE_STAT_PATH=$data" 'FAKE_STAT_VALUE=99999:700'

setup_fixture
mv "$data" "$data.saved"
ln -s "$data.saved" "$data"
expect_rejection 'symlink data directory' 'Missing or symlink private state directory'
[[ -L "$data" && -d "$data.saved" ]]

setup_fixture
write_config 0.0.0.0 48101
expect_rejection 'public bind address' 'private loopback template'

setup_fixture
write_config 127.0.0.1 48102
expect_rejection 'wrong reserved port' 'private loopback template'

setup_fixture
mkdir -m 700 "$data/runtime"
printf '%s\n' '[global]' 'address = "0.0.0.0"' > "$data/runtime/config.override.toml"
chmod 600 "$data/runtime/config.override.toml"
expect_rejection 'runtime config override' 'Runtime config override is unsupported'

setup_fixture
if /usr/bin/env \
  PATH="$bin_dir:/usr/bin:/bin" HOME="$tmp" \
  TC2481_STATE_DIR="$state" TC2481_LAB_MANIFEST="$tmp/manifest.json" \
  TINYCLOUD_BIN="$fake_node" \
  TINYCLOUD_ADDRESS=0.0.0.0 TINYCLOUD_PORT=48102 \
  TINYCLOUD__GLOBAL__ADDRESS=0.0.0.0 TINYCLOUD__GLOBAL__PORT=1 \
  ROCKET_ADDRESS=0.0.0.0 ROCKET_PORT=1 \
  "$runner" start candidate-box > "$output" 2>&1; then
  printf 'FAIL: fake candidate unexpectedly became healthy\n' >&2
  exit 1
fi
[[ "$(<"$marker")" == 'clean environment' ]]
/usr/bin/grep -Fq 'Node startup failed for candidate-box' "$output"
[[ ! -e "$node/run/node.pid" ]]
printf 'PASS: TinyCloud/Rocket environment overrides are not inherited\n'
