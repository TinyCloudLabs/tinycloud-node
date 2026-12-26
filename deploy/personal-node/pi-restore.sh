#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
disk=/srv/tinycloud
config=/etc/tinycloud-node
unit=tinycloud-personal.service
current=/opt/tinycloud-node/current

fail() { printf '%s\n' "$*" >&2; exit 1; }
require_disk() {
  local expected uuid
  expected=$(findmnt --fstab -rn -o SOURCE --mountpoint "$disk") || fail "No disk configured for $disk"
  uuid=$(findmnt -rn -o UUID --mountpoint "$disk") || fail "Mount the USB disk at $disk first"
  [[ -n "$uuid" && "$expected" == "UUID=$uuid" ]] || fail "The mounted disk does not match the UUID in /etc/fstab"
}

[[ $# == 1 ]] || fail "Usage: $0 SNAPSHOT_DIR"
backup=$1
# Leave the service stopped, including at the next boot, if restore fails.
sudo systemctl disable --now "$unit"
require_disk
for file in data.tar.gz version tinycloud.toml node-key.gpg; do
  [[ -f "$backup/$file" && -r "$backup/$file" && -s "$backup/$file" ]] || fail "Snapshot file missing, unreadable or empty: $file"
done
version=$(<"$backup/version")
[[ -n "$version" ]] || fail 'The snapshot does not name a version'

data_stage=
config_stage=
cleanup() {
  if [[ -n "$data_stage" ]]; then sudo rm -rf -- "$data_stage"; fi
  if [[ -n "$config_stage" ]]; then sudo rm -rf -- "$config_stage"; fi
}
trap cleanup EXIT
data_stage=$(sudo mktemp -d "$disk/restore.XXXXXXXX")
config_stage=$(sudo mktemp -d "$config/restore.XXXXXXXX")
sudo tar -C "$data_stage" -xzf "$backup/data.tar.gz" -- data
sudo test -d "$data_stage/data" || fail 'Snapshot does not contain a data directory'
sudo install -m 0644 "$backup/tinycloud.toml" "$config_stage/tinycloud.toml"
gpg --no-symkey-cache --pinentry-mode loopback --decrypt "$backup/node-key.gpg" |
  sudo systemd-creds encrypt --with-key=host --name=node-key - "$config_stage/node-key.cred"

for file in tinycloud.toml node-key.cred; do
  if sudo test -e "$config/$file"; then
    sudo cp -a -- "$config/$file" "$config_stage/$file.before-restore"
  fi
done
if [[ -L "$current" ]]; then
  readlink "$current" | sudo tee "$config_stage/version.before-restore" >/dev/null
fi
require_disk
# Keep the recovery directories once the first live path can change.
trap - EXIT
printf 'Recovery directories: %s and %s\n' "$data_stage" "$config_stage"
sudo bash "$here/pi-install.sh" "$version"
if sudo test -e "$disk/data"; then
  sudo mv -T -- "$disk/data" "$data_stage/data.before-restore"
fi
sudo mv -T -- "$data_stage/data" "$disk/data"
sudo mv -T -- "$config_stage/tinycloud.toml" "$config/tinycloud.toml"
sudo mv -T -- "$config_stage/node-key.cred" "$config/node-key.cred"
sudo systemctl enable --now "$unit"
