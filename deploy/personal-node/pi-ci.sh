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
start() {
  sudo systemctl start "$unit"
  for _ in {1..120}; do
    if curl -fs --max-time 1 "$url/healthz" >/dev/null; then
      curl -fsS "$url/version" | jq -e --arg version "$1" '.version == $version' >/dev/null
      return
    fi
    sleep 0.5
  done
  fail 'The ARM node did not become healthy'
}
probe() { printf '%s\n' "$owner" | timeout 30 node "$here/pi-probe.cjs" "$1" "$url"; }
node_did() { curl -fsS "$url/.well-known/tinycloud/node-keys" | jq -er .nodeDid; }

sudo useradd --system --no-create-home --shell /usr/sbin/nologin tinycloud-node
sudo install -d -m 0755 "$disk"
sudo install -D -m 0644 "$here/tinycloud.toml" "$config/tinycloud.toml"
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
[[ -z "$(sudo find "$disk/data" -mindepth 1 -print -quit)" ]] || fail 'The node wrote under the unmounted disk'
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
probe seed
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
sudo tar -C "$disk" -czf "$work/data.tar.gz" data
readlink "$root/current" > "$work/version"
sudo systemd-creds decrypt --name=node-key "$config/node-key.cred" - |
  gpg_backup --symmetric --cipher-algo AES256 --output "$work/node-key.gpg"

install_version
start "$current_version"
probe verify
[[ "$(node_did)" == "$identity" ]]
sudo systemctl stop "$unit"
sudo mv -- "$disk/data" "$disk/upgraded"
sudo tar -C "$disk" -xzf "$work/data.tar.gz"
gpg_backup --decrypt "$work/node-key.gpg" |
  sudo systemd-creds encrypt --with-key=host --name=node-key - "$config/restored-key.cred"
sudo mv -T -- "$config/restored-key.cred" "$config/node-key.cred"
sudo ln -sfnT "$(<"$work/version")" "$root/current"
start "$previous_version"
probe verify
[[ "$(node_did)" == "$identity" ]]
printf '%s\n' 'ARM systemd lifecycle passed: install, missing key and disk, restart, upgrade, rollback from backup'
