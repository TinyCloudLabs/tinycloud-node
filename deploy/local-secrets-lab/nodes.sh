#!/usr/bin/env bash
set -euo pipefail
umask 077

state_dir="${TC2481_STATE_DIR:-$HOME/.local/state/tc-2481}"
manifest="${TC2481_LAB_MANIFEST:-/var/tmp/local-secrets/lab-origins.json}"
registry_origin='http://127.0.0.1:48100'

fail() { printf '%s\n' "$*" >&2; exit 1; }

node_dir() { printf '%s/nodes/%s' "$state_dir" "$1"; }
node_port() {
  case "$1" in
    candidate-box) printf '48101' ;;
    source-encryption) printf '48102' ;;
    *) fail "Unknown node: $1" ;;
  esac
}
node_origin() { printf 'http://127.0.0.1:%s' "$(node_port "$1")"; }
assert_port_closed() {
  local port
  port="$(node_port "$1")"
  [[ -z "$(ss -ltnH "sport = :$port")" ]] ||
    fail "Unowned listener on reserved loopback port $port; refusing to mark node stopped"
}

ensure_layout() {
  local name="$1" dir path
  dir="$(node_dir "$name")"
  for path in "$state_dir/nodes" "$dir" "$dir/data" "$dir/config" "$dir/run" "$dir/logs"; do
    mkdir -m 700 -p "$path"
    chmod 700 "$path"
    [[ "$(stat -c '%u' "$path")" == "$(id -u)" ]] || fail "Wrong owner on private state directory: $path"
  done
}
assert_private_dir() {
  local path="$1" resolved
  [[ -d "$path" && ! -L "$path" ]] ||
    fail "Missing or symlink private state directory: $path"
  resolved="$(realpath -e -- "$path")" || fail "Cannot resolve private state directory: $path"
  [[ "$resolved" == "$path" ]] ||
    fail "Non-canonical private state directory: $path"
  [[ "$(stat -c '%u:%a' -- "$path")" == "$(id -u):700" ]] ||
    fail "Unexpected owner or mode on private state directory: $path"
}

assert_start_state() {
  local dir="$1" config="$2" path
  for path in "$state_dir" "$state_dir/nodes" "$dir" "$dir/data" "$dir/config" "$dir/run" "$dir/logs"; do
    assert_private_dir "$path"
  done
  [[ -f "$config" && ! -L "$config" ]] ||
    fail "Node config must be a non-symlink regular file: $config"
  [[ "$(realpath -e -- "$config")" == "$config" &&
    "$(stat -c '%u:%a' -- "$config")" == "$(id -u):600" ]] ||
    fail "Unexpected owner, mode, or path on private node config: $config"
}

assert_start_bind() {
  local name="$1" dir="$2" config="$3" port="$4" runtime_dir override
  local -a lines
  mapfile -t lines < "$config"
  [[ "${#lines[@]}" -eq 16 &&
    "${lines[0]}" == '[global]' &&
    "${lines[1]}" == 'address = "127.0.0.1"' &&
    "${lines[2]}" == "port = $port" &&
    -z "${lines[3]}" &&
    "${lines[4]}" == '[global.storage]' &&
    "${lines[5]}" == "datadir = \"$dir/data\"" &&
    -z "${lines[6]}" &&
    "${lines[7]}" == '[global.storage.blocks]' &&
    "${lines[8]}" == 'type = "Local"' &&
    -z "${lines[9]}" &&
    "${lines[10]}" == '[global.keys]' &&
    "${lines[11]}" == 'type = "Static"' &&
    "${lines[12]}" =~ ^secret\ =\ \"[A-Za-z0-9_-]{64}\"$ &&
    -z "${lines[13]}" &&
    "${lines[14]}" == '[global.spaces]' &&
    "${lines[15]}" == "registry_v2 = \"$registry_origin\"" ]] ||
    fail "Node config does not match the private loopback template for $name"

  runtime_dir="$dir/data/runtime"
  override="$runtime_dir/config.override.toml"
  [[ ! -L "$runtime_dir" && ( ! -e "$runtime_dir" || -d "$runtime_dir" ) ]] ||
    fail "Unsafe runtime config directory for $name"
  [[ ! -e "$override" && ! -L "$override" ]] ||
    fail "Runtime config override is unsupported for lab node $name"
}

init_node() {
  local name="$1" port dir config secret
  port="$(node_port "$name")"
  dir="$(node_dir "$name")"
  ensure_layout "$name"
  config="$dir/config/tinycloud.toml"
  if [[ -e "$config" ]]; then
    [[ -f "$config" && "$(stat -c '%u:%a' "$config")" == "$(id -u):600" ]] ||
      fail "Refusing to replace or use non-private config: $config"
    printf '%s already initialized\n' "$name"
    return
  fi
  secret="$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')"
  cat > "$config" <<EOF
[global]
address = "127.0.0.1"
port = $port

[global.storage]
datadir = "$dir/data"

[global.storage.blocks]
type = "Local"

[global.keys]
type = "Static"
secret = "$secret"

[global.spaces]
registry_v2 = "$registry_origin"
EOF
  unset secret
  chmod 600 "$config"
  printf '%s initialized with private static node identity\n' "$name"
}

manifest_process() {
  local name="$1" state="$2" pid="$3" did="$4" tmp
  [[ -f "$manifest" ]] || fail "Lab manifest is missing: $manifest"
  jq -e --arg name "$name" 'any(.nodes[]; .name == $name)' "$manifest" >/dev/null ||
    fail "Node is absent from lab manifest: $name"
  tmp="$(mktemp "$(dirname "$manifest")/.lab-origins.XXXXXX")"
  if ! jq --arg name "$name" --arg state "$state" --arg did "$did" --argjson pid "$pid" \
    '.nodes |= map(if .name == $name then . + {process: {state: $state, pid: $pid}} + (if $did == "" then {} else {did: $did} end) else . end)' \
    "$manifest" > "$tmp"; then
    rm -f "$tmp"
    fail "Could not update lab process manifest"
  fi
  chmod 644 "$tmp"
  mv "$tmp" "$manifest"
}

process_pid() {
  local name="$1" dir pid expected cwd hash
  local -a argv
  dir="$(node_dir "$name")"
  [[ -s "$dir/run/node.pid" && -s "$dir/run/binary" && -s "$dir/run/binary.sha256" ]] || return 1
  pid="$(<"$dir/run/node.pid")"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 2
  kill -0 "$pid" 2>/dev/null || return 1
  expected="$(<"$dir/run/binary")"
  cwd="$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)"
  mapfile -d '' -t argv < "/proc/$pid/cmdline" || return 2
  [[ "${argv[0]:-}" == "$expected" &&
    "${argv[1]:-}" == serve &&
    "${argv[2]:-}" == --config &&
    "${argv[3]:-}" == "$dir/config/tinycloud.toml" &&
    "$cwd" == "$dir/config" ]] || return 2
  hash="$(sha256sum "/proc/$pid/exe" 2>/dev/null | cut -d ' ' -f 1)"
  [[ "$hash" == "$(<"$dir/run/binary.sha256")" ]] || return 2
  printf '%s' "$pid"
}

identity_did() {
  local origin="$1" info keys info_did keys_did
  info="$(curl -fsS --max-time 3 "$origin/info")" || fail "Node /info failed at $origin"
  keys="$(curl -fsS --max-time 3 "$origin/.well-known/tinycloud/node-keys")" ||
    fail "Node public-key endpoint failed at $origin"
  info_did="$(jq -er '.nodeId' <<< "$info")" || fail "Missing nodeId at $origin/info"
  keys_did="$(jq -er '.nodeDid' <<< "$keys")" || fail "Missing nodeDid at $origin/.well-known/tinycloud/node-keys"
  [[ "$info_did" == "$keys_did" ]] || fail "Node identity endpoints disagree at $origin"
  printf '%s' "$info_did"
}

start_node() {
  local name="$1" dir port origin config binary hash pid did attempt process_rc
  dir="$(node_dir "$name")"
  port="$(node_port "$name")"
  origin="$(node_origin "$name")"
  config="$dir/config/tinycloud.toml"
  assert_start_state "$dir" "$config"
  assert_start_bind "$name" "$dir" "$config" "$port"
  [[ -n "${TINYCLOUD_BIN:-}" ]] || fail 'Set TINYCLOUD_BIN to the candidate tinycloud executable'
  binary="$(realpath -e "$TINYCLOUD_BIN")"
  [[ -x "$binary" ]] || fail "Candidate is not executable: $binary"
  hash="$(sha256sum "$binary" | cut -d ' ' -f 1)"
  if pid="$(process_pid "$name")"; then
    [[ "$(<"$dir/run/binary.sha256")" == "$hash" ]] || fail "$name is running an older candidate binary; stop it before restart"
    did="$(identity_did "$origin")"
    printf '%s already running at %s did=%s pid=%s\n' "$name" "$origin" "$did" "$pid"
    manifest_process "$name" running "$pid" "$did"
    return
  else
    process_rc=$?
    [[ "$process_rc" != 2 ]] || fail "PID file for $name identifies another process; refusing control"
  fi
  if [[ -s "$dir/run/node.pid" ]]; then
    pid="$(<"$dir/run/node.pid")"
    kill -0 "$pid" 2>/dev/null && fail "Stale PID file for $name points to a live process"
    rm -f "$dir/run/node.pid" "$dir/run/binary" "$dir/run/binary.sha256"
  fi
  [[ -z "$(ss -ltnH "sport = :$port")" ]] || fail "Reserved loopback port $port is already in use"
  printf '%s\n' "$binary" > "$dir/run/binary"
  printf '%s\n' "$hash" > "$dir/run/binary.sha256"
  chmod 600 "$dir/run/binary" "$dir/run/binary.sha256"
  (
    cd "$dir/config"
    exec /usr/bin/nohup /usr/bin/env -i "HOME=${HOME:-}" PATH=/usr/bin:/bin "$binary" serve --config "$config"
  ) >> "$dir/logs/node.log" 2>&1 < /dev/null &
  pid=$!
  printf '%s\n' "$pid" > "$dir/run/node.pid"
  chmod 600 "$dir/run/node.pid" "$dir/logs/node.log"
  for attempt in {1..30}; do
    if curl -fsS --max-time 2 "$origin/healthz" -o /dev/null 2>/dev/null; then
      did="$(identity_did "$origin")"
      manifest_process "$name" running "$pid" "$did"
      printf '%s started at %s did=%s pid=%s\n' "$name" "$origin" "$did" "$pid"
      return
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      rm -f "$dir/run/node.pid" "$dir/run/binary" "$dir/run/binary.sha256"
      fail "Node startup failed for $name; inspect its private log"
    fi
    sleep 1
  done
  stop_node "$name"
  fail "Node health did not become ready for $name; inspect its private log"
}

stop_node() {
  local name="$1" dir pid attempt process_rc
  dir="$(node_dir "$name")"
  if [[ ! -s "$dir/run/node.pid" ]]; then
    assert_port_closed "$name"
    manifest_process "$name" stopped null ''
    printf '%s stopped\n' "$name"
    return
  fi
  if pid="$(process_pid "$name")"; then
    kill -TERM "$pid"
    for attempt in {1..30}; do
      if ! kill -0 "$pid" 2>/dev/null; then
        assert_port_closed "$name"
        rm -f "$dir/run/node.pid" "$dir/run/binary" "$dir/run/binary.sha256"
        manifest_process "$name" stopped null ''
        printf '%s stopped\n' "$name"
        return
      fi
      sleep 1
    done
    fail "$name did not stop after SIGTERM; no SIGKILL was sent"
  else
    process_rc=$?
    [[ "$process_rc" != 2 ]] || fail "PID file for $name identifies another process; refusing to signal it"
    assert_port_closed "$name"
    rm -f "$dir/run/node.pid" "$dir/run/binary" "$dir/run/binary.sha256"
    manifest_process "$name" stopped null ''
    printf '%s already stopped\n' "$name"
  fi
}
status_node() {
  local name="$1" dir origin pid did process_rc
  dir="$(node_dir "$name")"
  origin="$(node_origin "$name")"
  if pid="$(process_pid "$name")"; then
    :
  else
    process_rc=$?
    [[ "$process_rc" != 2 ]] || fail "PID file for $name identifies another process; refusing status"
    assert_port_closed "$name"
    if [[ -s "$dir/run/node.pid" ]]; then rm -f "$dir/run/node.pid" "$dir/run/binary" "$dir/run/binary.sha256"; fi
    manifest_process "$name" stopped null ''
    printf '%s stopped\n' "$name"
    return
  fi
  curl -fsS --max-time 3 "$origin/healthz" -o /dev/null || fail "$name is running but /healthz failed"
  did="$(identity_did "$origin")"
  manifest_process "$name" running "$pid" "$did"
  printf '%s healthy at %s did=%s pid=%s\n' "$name" "$origin" "$did" "$pid"
}


select_nodes() {
  case "$1" in
    all) printf '%s\n' candidate-box source-encryption ;;
    candidate-box|source-encryption) printf '%s\n' "$1" ;;
    *) fail 'Node must be candidate-box, source-encryption, or all' ;;
  esac
}

action="${1:-}"
target="${2:-all}"
[[ $# -le 2 ]] || fail 'Usage: nodes.sh {init|start|status|stop} [candidate-box|source-encryption|all]'
case "$action" in
  init)
    while IFS= read -r name; do init_node "$name"; done < <(select_nodes "$target")
    ;;
  start)
    while IFS= read -r name; do start_node "$name"; done < <(select_nodes "$target")
    ;;
  status)
    while IFS= read -r name; do status_node "$name"; done < <(select_nodes "$target")
    ;;
  stop)
    while IFS= read -r name; do stop_node "$name"; done < <(select_nodes "$target")
    ;;
  *) fail 'Usage: nodes.sh {init|start|status|stop} [candidate-box|source-encryption|all]' ;;
esac
