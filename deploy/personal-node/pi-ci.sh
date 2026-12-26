#!/usr/bin/env bash
# Disposable native arm64 GitHub runner only. Uses systemd, fstab and a loop disk.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=release.env
source "$here/release.env"
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && "$(uname -m)" == aarch64 ]] ||
  { printf '%s\n' 'Run only on an isolated GitHub-hosted arm64 runner' >&2; exit 1; }
printf 'ARM page size: %s bytes\n' "$(getconf PAGESIZE)"
work=$(mktemp -d)
disk=/srv/tinycloud
unit=tinycloud-personal.service
config=/etc/tinycloud-node
root=/opt/tinycloud-node
url=http://127.0.0.1:8000
loop=
fail() { printf '%s\n' "$*" >&2; exit 1; }
cleanup() {
  sudo systemctl stop "$unit" || true
  if mountpoint -q "$disk"; then sudo umount "$disk" || true; fi
  if [[ -n "$loop" ]]; then sudo losetup -d "$loop" || true; fi
  sudo rm -rf -- "$work"
}
trap cleanup EXIT

export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
owner=$(openssl rand -hex 32)
passphrase=$(openssl rand -base64 48)
gpg_backup() {
  gpg --batch --pinentry-mode loopback --no-symkey-cache --passphrase-fd 3 "$@" \
    3< <(printf '%s\n' "$passphrase")
}
install_version() { sudo bash "$here/pi-install.sh" "$@"; }
await_version() {
  # $1 is expanded by the timed child shell.
  # shellcheck disable=SC2016
  timeout 180s sh -c 'until curl -fs --max-time 2 "$1/healthz" >/dev/null; do sleep 1; done' sh "$url" ||
    fail 'The ARM node did not become healthy'
  curl -fsS "$url/version" | jq -e --arg version "$1" '.version == $version' >/dev/null
}
start() {
  sudo systemctl start "$unit"
  await_version "$1"
}
probe() { printf '%s\n' "$owner" | timeout 30 node "$here/pi-probe.cjs" "$1" "$url"; }
node_did() { curl -fsS "$url/.well-known/tinycloud/node-keys" | jq -er .nodeDid; }

sudo useradd --system --no-create-home --shell /usr/sbin/nologin tinycloud-node
sudo install -d -m 0755 "$disk"
sudo install -D -m 0644 "$here/pi.toml" "$config/tinycloud.toml"
sudo install -D -m 0755 "$here/pi-serve.sh" /usr/local/libexec/tinycloud-pi-serve
sudo install -D -m 0644 "$here/$unit" "/etc/systemd/system/$unit"
install_version
status=0
TINYCLOUD_STORAGE__DATADIR="$work/no-key" timeout 30 "$root/current/tinycloud-node" \
  serve --config "$config/tinycloud.toml" >"$work/no-key.log" 2>&1 || status=$?
if [[ "$status" != 1 ]] || ! grep -Fxq '  Missing secret' "$work/no-key.log"; then
  fail 'The ARM binary did not refuse startup with the expected missing-key error'
fi
printf '%s\n' 'ARM missing-key startup failed as required'

# Register a disk by UUID before attaching it. Prove startup cannot use the SD
# directory under the mount, even though its permissions would allow writes.
truncate -s 256M "$work/disk.img"
mkfs.ext4 -q -F "$work/disk.img"
uuid=$(blkid -s UUID -o value "$work/disk.img")
printf 'UUID=%s %s ext4 defaults,nofail,x-systemd.device-timeout=5s 0 2\n' "$uuid" "$disk" |
  sudo tee -a /etc/fstab >/dev/null
openssl rand -base64 48 | tr '+/' '-_' |
  sudo systemd-creds encrypt --with-key=host --name=node-key - "$config/node-key.cred"
sudo chown tinycloud-node:tinycloud-node "$disk"
sudo install -d -o tinycloud-node -g tinycloud-node "$disk/data"
sudo systemctl daemon-reload
sudo systemctl enable "$unit"
status=0
timeout 60 sudo systemctl start "$unit" || status=$?
[[ "$status" == 1 ]] || fail "Expected startup to fail without the disk, got exit $status"
! mountpoint -q "$disk" || fail 'The test disk unexpectedly mounted'
[[ -z "$(sudo find "$disk/data" -mindepth 1 -print -quit)" ]] || fail 'The node created staging or data under the unmounted disk'
! sudo systemctl is-active --quiet "$unit" || fail 'The service is active without its disk'
sudo rmdir "$disk/data"
printf '%s\n' 'An absent USB mount prevented startup without creating a fallback store'

loop=$(sudo losetup --find --show "$work/disk.img")
sudo udevadm settle
sudo mount "$disk"
[[ "$(findmnt -no UUID --mountpoint "$disk")" == "$uuid" ]]
sudo install -d -m 0700 -o tinycloud-node -g tinycloud-node "$disk/data"
start "$current_version"
sudo systemctl is-active --quiet systemd-time-wait-sync.service
staging="$disk/data/staging"
[[ "$(sudo stat -c '%U:%a' "$staging")" == tinycloud-node:700 ]]
[[ "$(sudo findmnt -no UUID --target "$staging")" == "$uuid" ]]
probe seed
probe upload
identity=$(node_did)
sudo systemctl restart "$unit"
start "$current_version"
probe verify
[[ "$(node_did)" == "$identity" ]]
sudo systemctl stop "$unit"
sudo mv -- "$disk/data" "$disk/fresh-current"
sudo install -d -m 0700 -o tinycloud-node -g tinycloud-node "$disk/data"

install_version "$previous_version"
start "$previous_version"
probe seed
identity=$(node_did)
sudo systemctl stop "$unit"
snapshot="$work/snapshot"
mkdir "$snapshot"
sudo tar -C "$disk" -czf "$snapshot/data.tar.gz" data
readlink "$root/current" > "$snapshot/version"
cp "$config/tinycloud.toml" "$snapshot/"
sudo systemd-creds decrypt --name=node-key "$config/node-key.cred" - |
  gpg_backup --symmetric --cipher-algo AES256 --output "$snapshot/node-key.gpg"

install_version
start "$current_version"
probe verify
[[ "$(node_did)" == "$identity" ]]
sudo touch "$disk/data/only-in-live-tree"
sudo cp "$config/node-key.cred" "$work/prior.cred"

# Feed GPG a passphrase from a pipe on CI, without changing the guide's command.
printf '%s\n' batch 'passphrase-fd 3' > "$GNUPGHOME/gpg.conf"
restore() {
  bash "$here/pi-restore.sh" "$1" 3< <(printf '%s\n' "$passphrase")
}
reject_restore() {
  if restore "$1"; then fail 'An invalid snapshot restored successfully'; fi
  [[ "$(systemctl show -p ActiveState --value "$unit")" == inactive ]]
  [[ "$(systemctl is-enabled "$unit")" == disabled ]]
  sudo test -f "$disk/data/only-in-live-tree"
  sudo cmp -s "$work/prior.cred" "$config/node-key.cred"
}

broken="$work/broken"
mkdir "$broken"
ln -s "$snapshot/"{version,tinycloud.toml,node-key.gpg} "$broken/"
printf '%s\n' 'not a tar archive' > "$broken/data.tar.gz"
reject_restore "$broken"
printf '%s\n' 'Invalid data archive left the service stopped and its live data and key intact'

start "$current_version"
ln -sfn "$snapshot/data.tar.gz" "$broken/data.tar.gz"
rm -- "$broken/node-key.gpg"
printf '%s\n' 'not a GPG message' > "$broken/node-key.gpg"
reject_restore "$broken"
printf '%s\n' 'Invalid key backup left the service stopped and its live data and key intact'

restore "$snapshot"
await_version "$previous_version"
probe verify
[[ "$(node_did)" == "$identity" ]]
sudo test ! -e "$disk/data/only-in-live-tree"
parked=$(sudo find "$disk" -name only-in-live-tree -print -quit)
[[ "$parked" == "$disk"/restore.*/data.before-restore/only-in-live-tree ]]
prior_credential=$(sudo find "$config" -name node-key.cred.before-restore -print -quit)
sudo cmp -s "$work/prior.cred" "$prior_credential"
printf '%s\n' 'ARM systemd lifecycle passed: install, missing key and disk, restart, upgrade, rollback from backup'
