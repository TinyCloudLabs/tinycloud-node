# Run a personal TinyCloud node

## Why

TinyCloud should be usable sovereignly. This means if TinyCloud Labs as an organization goes away, you should still be able to use the technology. You should be able to use it without interference from anyone. And you should be fully in control of where your data lives and who has access to it.

We use the same tools as crypto, which already lets people use money in a sovereign way. This is how we apply them to data.

This is a little more involved and more technical, but sovereignty requires you to be more involved. We think TinyCloud should be available and accessible to everyone, which is why we built it as a service. This guide is for those who are called to sovereignty.

There are two ways to run your own node:

- **[On your Mac or Linux computer](#local-personal-node-macos--linux).** One install, a background service for your user, and a menu bar icon. This is the easy path.
- **[On a Linux server with Docker Compose](#vps-docker-compose).** An always-on node on your own domain, with Caddy HTTPS.

## Local personal node (macOS & Linux)

### Install

On a Mac, with [Homebrew](https://brew.sh):

```bash
brew install tinycloudlabs/tap/tinycloud
tinycloud setup
```

On a Mac or Linux computer with Node.js:

```bash
npm install -g @tinycloud/cli
tinycloud setup
```

Homebrew installs the TinyCloud CLI and this node together. `tinycloud setup` installs the node as a service for your user (launchd on macOS, a systemd user unit on Linux), starts it on `127.0.0.1` and pins the node's DID in your CLI profile. The service starts at login and restarts if the node exits unexpectedly. A Homebrew install points the service at Homebrew's stable `opt/tinycloud-node` link, so `brew upgrade` keeps it running on the new version.

The node's public API listens on `127.0.0.1` only and answers browser apps such as `https://tinycloud.one` and `https://openkey.so` straight away.

On macOS, the node keeps your content in a `Storage.noindex` folder, so Spotlight leaves it out of search.

### Day to day

```bash
tinycloud node status
tinycloud node start
tinycloud node stop
tinycloud node restart
tinycloud node logs
tinycloud node doctor
tinycloud node tray --install-autostart
```

`status` shows whether the node is running, its address and its DID. `logs` shows recent output, read from the log files when the node is stopped. `doctor` checks the installation and says what to fix. `tray --install-autostart` adds a TinyCloud icon to the menu bar (or a Linux desktop tray) and opens it at login.

### Reach your node from other devices

```bash
tinycloud node link enable
tinycloud node remote enable tinycloud-link
```

`link enable` claims a `*.local.tinycloud.link` name and a real certificate for HTTPS on your local network; the certificate's private key stays on your computer. `remote enable tinycloud-link` gives the node a `tinycloud.link` name reachable from anywhere: the node dials out to the relay, so you open no ports. `tinycloud node remote enable tailscale` and `tinycloud node remote enable cloudflare` serve it through your own Tailscale tailnet or Cloudflare Tunnel instead.

### Back up your node key

Your node has its own key. It is the node's identity, and owners who host data on the node delegate to it.

```bash
tinycloud node key backup
```

This asks for a passphrase and writes a sealed backup of the node key. Keep the backup and the passphrase in separate places, both off this computer. Make the backup as soon as setup finishes.

**If you lose the node key**, the node cannot start as itself again and the data it holds can no longer be read: treat the node and its data as gone. With the backup, the node comes back with the same identity and data.

### The service commands underneath

The CLI drives the `tinycloud-node` binary. Its service commands are available directly:

```bash
tinycloud-node node service install --port 8081 --json
tinycloud-node node service status --json
tinycloud-node node service start
tinycloud-node node service stop
tinycloud-node node service restart
tinycloud-node node service uninstall
```

`install` writes a first-run `tinycloud.toml` if none exists. `--port` sets the public API port in it; the API stays on `127.0.0.1` unless the config names another address. `--json` prints the installed service's status: `configPath`, `dataPath`, `publicApi`, `keyBackend`, `version` and `nodeDid`. `TINYCLOUD_NODE_CONFIG_ROOT` moves config, data and logs to one directory on both macOS and Linux.

## VPS (Docker Compose)

This ordinary-server profile runs one node with local SQLite, local blocks and Caddy HTTPS. [`compose.yaml`](compose.yaml) pins the published **1.22.0** node image and Caddy **2.10.2**, each by its multi-platform image digest. The image's entrypoint is `/tinycloud-node`, which starts the server; `compose.yaml` mounts this directory's [`tinycloud.toml`](tinycloud.toml) over the config bundled in the image. Pin by digest; do not use a mutable tag such as `latest`.

### Preflight

- An ordinary Linux VPS with Docker Engine and Compose v2, `bash`, `curl`, `jq`, `openssl`, `tar`, `sudo`, Node.js 22 and npm. Clone this repository at the revision carrying the guide.
- A domain you own, with its A/AAAA record pointing at the VPS, and ports 80 and 443 free and reachable so Caddy can get a certificate and serve HTTPS. Only Caddy's 80 and 443 are public: keep the node's HTTP port 8000, its metrics port 8001 and the Docker socket off the internet.
- A persistent local filesystem with room for the live data and a full backup. `node.sh init` sets only that dedicated data directory to UID/GID 1000, the image's non-root user.
- A unique `NODE_HOME` path for this installation. Keep its `node.env` (the node identity root) and your Ethereum private key separate, private and recoverable, and never in git, CI logs or a public volume. Back up the node identity independently of the data, and keep the original root through upgrades: it is the node's identity.
- This profile has no hosted billing or quota URL. The EGPL-1.5 license applies.

Every command below is a [`node.sh`](node.sh) operation that [the CI rehearsal](ci.sh) also runs. Run them from the repository root.

### Provision and launch

```bash
npm ci --prefix test/probe
export NODE_HOME="$HOME/personal-tinycloud"
bash deploy/personal-node/node.sh init node.example.com
bash deploy/personal-node/node.sh check-missing-key
bash deploy/personal-node/node.sh start
bash deploy/personal-node/node.sh check-version 1.22.0
```

Replace `node.example.com` with your domain. `init` writes a unique 48-byte random Static root to a `0600` private `node.env` and never prints it. The mounted keyless `tinycloud.toml` makes the node refuse to start without that root. `check-missing-key` runs before `start`: it requires the node's exact `Missing secret` diagnostic and rejects any other failure without printing its logs. CI also starts the bare image with no mount, key or environment (`check-bare-image-missing-key`) and requires the same diagnostic. Caddy obtains and renews a public certificate.

The config loader accepts both single-underscore nesting (`TINYCLOUD_KEYS_TYPE`, `TINYCLOUD_STORAGE_DATADIR`) and canonical double-underscore nesting (`TINYCLOUD_KEYS__TYPE`, `TINYCLOUD_STORAGE__DATADIR`), and applies canonical values last when both are set. This profile uses the canonical form.

To prove owner-held EOA operations, put your wallet's 32-byte hexadecimal private key (without `0x`) in its own `0600` file outside `NODE_HOME`, then run:

```bash
bash deploy/personal-node/node.sh seed /secure/path/owner.key
bash deploy/personal-node/node.sh restart
bash deploy/personal-node/node.sh verify /secure/path/owner.key
```

The pinned `@tinycloud/node-sdk` signs in, hosts an owned space, and writes and reads a KV object and a SQL row. `verify` checks their exact values and the node's public identity after the restart. Only the key file's path is passed on the command line. Your wallet key is not part of the node backup; keep it separately.

### Offline backup and fresh restore

`backup` stops the node, archives the whole `/data` tree while SQLite and SQL actors are closed, encrypts `node.env` as a separate artifact and restarts the node. Keep the data archive somewhere private, or encrypt it with your backup tool. The passphrase file is in neither artifact. Keep the backup and the passphrase in separate secure places, and test recovery regularly.

```bash
# Generate a strong private passphrase file outside the node and backup tree.
export BACKUP_PASSPHRASE_FILE=/secure/path/node-backup-passphrase
umask 077
openssl rand -base64 48 > "$BACKUP_PASSPHRASE_FILE"
bash deploy/personal-node/node.sh backup /secure/path/node-backup-2026-10-16 "$BACKUP_PASSPHRASE_FILE"

# On the destination, copy the encrypted backup, passphrase and owner wallet
# by independent secure channels. Stop the old node, repoint DNS to the new
# host, then start the restored node after Caddy can obtain its certificate.
export NODE_HOME="$HOME/personal-tinycloud-restored"
bash deploy/personal-node/node.sh restore /secure/path/node-backup-2026-10-16 "$BACKUP_PASSPHRASE_FILE"
bash deploy/personal-node/node.sh start
bash deploy/personal-node/node.sh check-version 1.22.0
bash deploy/personal-node/node.sh verify /secure/path/owner.key
```

Restore into a fresh host or directory, and run one live node per identity and domain. Stop the old node before the DNS cutover, wait for the new host's certificate, then verify before admitting clients. If verification fails, stop the destination and point DNS back at the old host. `verify` compares the node DID saved before the backup and the signed KV and SQL data, so a different root fails instead of quietly rotating the identity. The backup is a full offline snapshot. Caddy's ACME state is not in it: the restored host gets its certificate again from the reachable domain.

### Upgrade and rollback

Take and verify an offline backup, stop the node, change the pinned image to a reviewed released digest, start it and verify identity and signed data. If verification fails, stop the candidate and restore the pre-upgrade backup into a fresh instance of the previous image. Never start an older binary against a database a newer one has migrated: an older image refuses to start when the database records a migration it does not ship.

CI rehearses this on a clean runner with [`ci.sh`](ci.sh): a fresh install on the current pin with the missing-key checks, signed data and a restart, then an upgrade from the previous image named in [`node.sh`](node.sh) with data checks before and after restart, fresh-volume restores, and a rollback that restores the pre-upgrade snapshot into another fresh instance of the previous image. Moving the pin to a later release means updating the current and previous images in `compose.yaml`, `node.sh` and `ci.sh` together and running the published-image CI job for the new pair.

```bash
# Run only on a disposable isolated runner with permission to create Docker
# containers. This is exactly the end-to-end job used by GitHub Actions.
bash deploy/personal-node/ci.sh
```

For a Caddy update, choose a reviewed release and resolve its published multi-platform index digest (for example, from the [Docker Hub tag metadata](https://hub.docker.com/v2/repositories/library/caddy/tags/2.10.2)). Replace only the `caddy@sha256:…` reference in `compose.yaml`, run the published-image CI job, and check certificate issuance and renewal on a staging domain before upgrading a live proxy. Keep the Caddy `/data` and `/config` volumes, and do not switch to a mutable tag.

The [personal-node workflow](../../.github/workflows/personal-node.yml) runs this guide: its `published-images` job is the evidence for the steps above, and its `dstack-profile` and `dstack-config-source` jobs cover the separate dstack Compose profile and the shipped key configuration.
