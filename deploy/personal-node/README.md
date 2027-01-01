# Run a personal TinyCloud node

- **Raspberry Pi 4, 4 GB, 64-bit OS and USB disk:** follow the [Raspberry Pi guide](raspberry-pi.md). It uses the published ARM Linux binary and systemd.
- **x86-64 Linux server with a public domain:** follow the Docker Compose guide below. It runs one node with SQLite, local blocks and Caddy HTTPS.

Neither guide sets up discovery or hosted-to-owned-node replication. Review the EGPL-1.5 license before deployment.

## Docker Compose on x86-64 Linux

The node image is pinned by digest in [`release.env`](release.env), currently **1.26.61**. The OCI index contains a `linux/amd64` image, not an ARM image. [`compose.yaml`](compose.yaml) also pins Caddy **2.10.2** by digest. Do not replace these with `latest`.

Use Docker Engine with Compose v2, `bash`, `curl`, `jq`, `openssl`, `tar`, `sudo`, Node.js 22 and npm. Point the domain's A/AAAA records at the server; allow Caddy to listen on 80/443 for HTTPS and certificate issuance. Do not publish the node's plain HTTP or metrics port, or the Docker socket. Use a filesystem with room for the live data and full backups. Run commands from a checkout of this repository.

```bash
npm ci --prefix test/probe
export NODE_HOME="$HOME/personal-tinycloud"
bash deploy/personal-node/node.sh init node.example.com
bash deploy/personal-node/node.sh check-missing-key
bash deploy/personal-node/node.sh start
bash deploy/personal-node/node.sh check-version
```

Replace `node.example.com` with your domain. `init` generates a unique node identity root in its private `node.env` and sets ownership on the dedicated data directory. Keep the identity private and preserve it across upgrades. `check-missing-key` expects the node to refuse startup without the installation root. Caddy manages the HTTPS certificate; leave client certificate checks on.

### Check persistence with a signed write

Use an owner wallet held separately from the node. In Bash:

```bash
read -rs -p 'Owner wallet private key (32 bytes in hex, no 0x): ' owner_key; printf '\n'
printf '%s\n' "$owner_key" | bash deploy/personal-node/node.sh seed -
bash deploy/personal-node/node.sh restart
printf '%s\n' "$owner_key" | bash deploy/personal-node/node.sh verify -
unset owner_key
```

Do not enable shell tracing. The pinned SDK checks the exact KV value, SQL row, and node identity after restart. Your wallet key is not part of the node backup.

### Offline backup and restore

Pause clients first. `backup` stops the node, saves the whole data tree and an encrypted copy of the node identity root, and starts the node again. Put the backup on separate encrypted storage: the data archive itself is not encrypted. Retain the passphrase separately and test recovery.

```bash
export BACKUP_PASSPHRASE_FILE=/secure/path/node-backup-passphrase
umask 077
openssl rand -base64 48 > "$BACKUP_PASSPHRASE_FILE"
bash deploy/personal-node/node.sh backup /secure/path/node-backup "$BACKUP_PASSPHRASE_FILE"
```

On the destination, copy the backup and retrieve the passphrase independently. Stop the old node before repointing DNS, then restore into a fresh directory. Wait for Caddy to obtain its certificate. The backup does not contain Caddy's certificate storage.

```bash
export NODE_HOME="$HOME/personal-tinycloud-restored"
bash deploy/personal-node/node.sh restore /secure/path/node-backup "$BACKUP_PASSPHRASE_FILE"
bash deploy/personal-node/node.sh start
bash deploy/personal-node/node.sh check-version
read -rs -p 'Owner wallet private key: ' owner_key; printf '\n'
printf '%s\n' "$owner_key" | bash deploy/personal-node/node.sh verify -
unset owner_key
```

For a backup taken before an upgrade, pass its version explicitly to `check-version`. If verification fails, stop the destination and revert DNS before resuming the old node. Do not run both copies at once.

### Upgrade and rollback

Take and verify an offline backup before you upgrade. From a checkout that pins the target release as current and your running release as previous, run `bash deploy/personal-node/node.sh upgrade`. Check the version and verify identity and signed data before accepting writes. If you need to go back, stop the upgraded node and restore the **pre-upgrade** backup into a fresh directory with the original image, as shown above. Do not start the older image against the upgraded database. Writes after the backup are not restored.

The [`published-images` CI job](../../.github/workflows/personal-node.yml) runs [`ci.sh`](ci.sh) with disposable volumes. It checks key enforcement, signed KV and SQL, restart, backup and restore, and the **1.22.0 → 1.26.61** upgrade and rollback. For the next release, move the current record to previous and update the version, image digest and ARM archive checksum in `release.env`. Check the member name in the ARM archive and run the Compose and ARM jobs for that pair.

For Caddy, change only its pinned digest in `compose.yaml`. Retain its `/data` and `/config` volumes; verify certificate issuance and renewal on your staging domain before upgrading a live proxy.
