# Run TinyCloud on a Raspberry Pi 4

Use Raspberry Pi OS Lite **64-bit**, a Pi 4 with **4 GB RAM**, and a **USB 3 SSD formatted as ext4**. Boot from the SD card and keep the whole TinyCloud data directory on the SSD. This guide uses the published **ARM64 tarball** under systemd; the current container image runs on x86-64 only. These recommendations are based on server measurements under simulated Pi limits, not on a physical Pi.

Shut the Pi down cleanly with `sudo poweroff` before cutting power. A UPS is recommended.

## 1. Prepare the OS and disk

On the Pi:

```sh
uname -m                    # aarch64
getconf GNU_LIBC_VERSION   # glibc 2.34 or newer
getconf PAGESIZE           # normally 4096 on a Pi 4
sudo apt update
sudo apt install ca-certificates curl git gnupg openssl xz-utils systemd-timesyncd
sudo timedatectl set-ntp true
lsblk -o NAME,TRAN,SIZE,FSTYPE,UUID,MOUNTPOINTS
```

Raspberry Pi OS Bookworm (glibc 2.36) and Trixie (2.41) meet the binary's requirement. Use an **ext4** partition on the USB disk. If it is not already ext4, prepare it first with a partitioning tool; formatting erases the selected partition. Identify it by size and USB connection, not by guessing a device name. If the desktop mounted it elsewhere, unmount it before continuing.

```sh
sudo install -d -m 0755 /srv/tinycloud
sudoedit /etc/fstab
```

Add this line, replacing `DISK_UUID` with the filesystem UUID shown by `lsblk`:

```fstab
UUID=DISK_UUID /srv/tinycloud ext4 defaults,nofail,x-systemd.device-timeout=30s 0 2
```

```sh
sudo systemctl daemon-reload
sudo mount /srv/tinycloud
findmnt --mountpoint /srv/tinycloud -o TARGET,SOURCE,FSTYPE,UUID
```

Continue only if this shows the USB partition and matching UUID. `nofail` lets the Pi boot without the disk, **not** TinyCloud: the service requires the mount and asserts that `/srv/tinycloud` is a mount point. Do not create the data directory until it is mounted.

## 2. Install and start

```sh
git clone https://github.com/TinyCloudLabs/tinycloud-node.git
cd tinycloud-node
sudo useradd --system --no-create-home --shell /usr/sbin/nologin tinycloud-node
mountpoint -q /srv/tinycloud &&
  sudo install -d -m 0700 -o tinycloud-node -g tinycloud-node /srv/tinycloud/data
sudo bash deploy/personal-node/pi-install.sh
sudo install -D -m 0644 deploy/personal-node/pi.toml /etc/tinycloud-node/tinycloud.toml
sudo install -D -m 0755 deploy/personal-node/pi-serve.sh /usr/local/libexec/tinycloud-pi-serve
sudo install -D -m 0644 deploy/personal-node/tinycloud-personal.service /etc/systemd/system/tinycloud-personal.service
```

The installer checks the release archive's SHA-256 before activating the binary. **First installation only:** generate the node's key into an encrypted systemd credential. Do not generate a key if you are restoring a node. Do not regenerate this credential on updates.

```sh
sudo test ! -e /etc/tinycloud-node/node-key.cred &&
  openssl rand -base64 48 | tr '+/' '-_' |
  sudo systemd-creds encrypt --with-key=host --name=node-key - /etc/tinycloud-node/node-key.cred
sudo systemctl daemon-reload
sudo systemctl enable --now --no-block tinycloud-personal.service
```

On boot, systemd waits for the USB mount and for time synchronization before starting TinyCloud. A Pi 4 without a real-time clock needs reachable NTP; signed requests depend on time. If the disk was absent at boot, reconnect it, run `sudo mount /srv/tinycloud`, then `sudo systemctl start --no-block tinycloud-personal.service`.

Once the disk is mounted and the clock is set, allow up to three minutes for the health check.

```sh
findmnt --mountpoint /srv/tinycloud
timedatectl status
systemctl status tinycloud-personal.service --no-pager
timeout 180s sh -c 'until curl -fs --max-time 2 http://127.0.0.1:8000/healthz; do sleep 1; done'
curl -fsS http://127.0.0.1:8000/version
sudo journalctl -u tinycloud-personal.service -b -n 50 --no-pager
df -h /srv/tinycloud
free -h
```

[`pi.toml`](pi.toml) sets `staging = "FileSystem"` under `[global.storage]`. The service sets `TMPDIR` to `/srv/tinycloud/data/staging` and creates it as `tinycloud-node` with mode `0700`, only after the mount check. Leave free space on the SSD for uploads and backups. App SQL stays at `synchronous = "full"`, and the service sets no memory limit.

## 3. Connect from another device

TinyCloud listens only on the Pi's loopback address. Enable SSH on the Pi with `sudo raspi-config` → Interface Options → SSH. On a client at home, open a tunnel and keep it open:

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8000:127.0.0.1:8000 YOUR_PI_USER@YOUR_PI_HOST
```

Point the client at `http://127.0.0.1:8000`; `/healthz` is a quick connection check. For access away from home, join the Pi and the client to a private VPN and use the Pi's VPN name or address in the same SSH command. Do not forward port 8000 or 8001 on your router or bind the node to a public address.

## 4. Back up, update, and go back

Use a separate, encrypted backup disk or backup location that is already mounted. Stop clients before making an offline snapshot. Replace `/mnt/backup` with that location. Keep the GPG passphrase separately; the `.cred` on the Pi is bound to this installation and is not your portable backup.

```bash
set -o pipefail
umask 077
backup=$(mktemp -d /mnt/backup/tinycloud.XXXXXXXX) &&
  mountpoint -q /srv/tinycloud && sudo systemctl stop tinycloud-personal.service &&
  sudo tar -C /srv/tinycloud -czf - data > "$backup/data.tar.gz" &&
  readlink /opt/tinycloud-node/current > "$backup/version" &&
  cp /etc/tinycloud-node/tinycloud.toml "$backup/" &&
  sudo systemd-creds decrypt --name=node-key /etc/tinycloud-node/node-key.cred - |
    gpg --pinentry-mode loopback --symmetric --cipher-algo AES256 --output "$backup/node-key.gpg"
```

Keep the backup only if every command succeeded. Check the archive with `tar -tzf "$backup/data.tar.gz" >/dev/null` and verify the passphrase with `gpg --no-symkey-cache --decrypt "$backup/node-key.gpg" >/dev/null`. The backup does not include your client or wallet credentials. Test restoration and keep a copy off the Pi.

For an update, leave the node stopped after backup. Use the guide checkout carrying the newer reviewed [`release.env`](release.env), then run:

```sh
sudo bash deploy/personal-node/pi-install.sh &&
  sudo systemctl start tinycloud-personal.service
```

Check health, version, and a known value from your client. For a backup without an update, just start the service again.

To restore on a different Pi, follow the disk and install steps, but skip key generation and startup. On either Pi, use a checkout that pins the version recorded in the backup. Make room on the USB disk for the restored data alongside any existing data. Stop clients before running this single command and enter your saved GPG passphrase when prompted:

```bash
bash deploy/personal-node/pi-restore.sh /mnt/backup/tinycloud.REPLACE_WITH_SNAPSHOT
```

The script stops TinyCloud and disables start at boot, checks the mounted UUID against `/etc/fstab`, and stages the data, config, and credential. It starts and re-enables the service only after all three are in place. It prints the recovery directories holding any parked `data.before-restore`, prior config, encrypted `node-key.cred.before-restore`, and previous version. If restore fails, leave the service stopped and fix the reported error before retrying. Do not start an older binary against the parked tree unless it is the matching version.

Check health, version and a known value before clients resume. Writes made after the snapshot are not in the restored copy. For a move, do not run both copies at once.

## What was tested

The [`pi-arm64` CI job](../../.github/workflows/personal-node.yml) rehearses the pinned binary install, a signed upload with filesystem staging, signed KV across a systemd restart, and upgrade from 1.22.0 with rollback. It checks that a missing key or disk prevents startup, that no staging directory appears without the disk, and that an invalid restore leaves the service stopped with its original data and credential. It uses an ext4 loop disk on an Ubuntu ARM runner, not USB hardware. QEMU user-mode also ran the 1.26.61 write–restart–read with a 16 KiB page-size option and Debian glibc 2.36. That does not prove behavior on a native 16 KiB kernel. No physical Pi or boot with an unset clock has been tested here.
