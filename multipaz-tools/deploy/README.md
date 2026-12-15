# Deploying `multipaz-tools` to `tools.multipaz.org`

This directory contains the systemd units and pull-based updater script for automatically deploying verified `main` builds of `multipaz-tools` published by [`.github/workflows/multipaz-tools.yml`](../../.github/workflows/multipaz-tools.yml).

## How It Works

1. Every PR and commit to `main` runs JVM unit tests (`:multipaz-tools:server:test`, `:multipaz:jvmTest`), Kotlin/JS Chrome tests (`:multipaz-tools:web:jsBrowserTest`), builds `server-all.jar`, and runs an end-to-end live Fat-JAR smoke test.
2. Verified `main` commits generate a GitHub/Sigstore SLSA build provenance bundle (`actions/attest-build-provenance`) and push `server-all.jar`, `metadata.json`, and `server-all.jar.sigstore.json` to `ghcr.io/openwallet-foundation/multipaz/multipaz-tools` tagged with `sha-<short>` and `main`.
3. Every 3 minutes, `multipaz-tools-updater.timer` runs `update-multipaz-tools.sh` on `tools.multipaz.org`:
   - Resolves `:main` digest via `oras` (fast no-op when already current).
   - Pulls the artifact by immutable `@sha256:...` digest and checks `sha256sum`.
   - Cryptographically verifies the Sigstore bundle (`GH_TOKEN="" gh attestation verify --bundle ...`) pinned to `openwallet-foundation/multipaz`, workflow `.github/workflows/multipaz-tools.yml`, `refs/heads/main`, the commit SHA, and GitHub-hosted runners.
   - Smoke-tests the candidate JAR in a temporary isolated directory on loopback (`STAGE_PORT`, default `18012`) as unprivileged user `multipaz-tools`.
   - Atomically flips `/opt/multipaz-tools/current`, restarts `multipaz-tools.service`, probes `http://127.0.0.1:8012/healthz`, and automatically rolls back to `/opt/multipaz-tools/previous` if live startup fails.

No GitHub PATs or SSH keys are stored on the server.

---

## One-Time GitHub Package Visibility Setup

After the first `main` merge completes the `publish` job in GitHub Actions:

1. Open the `multipaz-tools` package under `openwallet-foundation` Packages (`https://github.com/orgs/openwallet-foundation/packages?repo_name=multipaz`).
2. Go to **Package settings** -> **Danger Zone** -> **Change visibility** -> **Public**.

Once public, `oras resolve` and `oras pull` work without authentication.

---

## Server Setup (`tools.multipaz.org`)

Run the following commands as `root` on the Debian/Ubuntu host.

### 1. Install Prerequisites (Java 21+, `jq`, `curl`, `gh` >= 2.66, `oras` 1.4.0)

First check whether Java 21+ is already installed at `/usr/bin/java`:

```bash
which java && java -version
```

- If `/usr/bin/java` is already Java 21+, skip installing OpenJDK below.
- Otherwise, on Debian 13+ / Ubuntu 24.04+ install `openjdk-21-jre-headless`; on **Debian 12 (Bookworm) / Ubuntu 22.04** (which lack `openjdk-21-jre-headless` in default apt repos), install Eclipse Temurin 21 from Adoptium:

```bash
apt-get update
apt-get install -y jq curl ca-certificates gnupg

# Only needed if `java -version` is missing or < 21 (Debian 12 / Ubuntu 22.04 example):
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://packages.adoptium.net/artifactory/api/gpg/key/public \
  | gpg --dearmor -o /etc/apt/keyrings/adoptium.gpg
chmod go+r /etc/apt/keyrings/adoptium.gpg
echo "deb [signed-by=/etc/apt/keyrings/adoptium.gpg] https://packages.adoptium.net/artifactory/deb $(. /etc/os-release && echo "$VERSION_CODENAME") main" \
  > /etc/apt/sources.list.d/adoptium.list
apt-get update
apt-get install -y temurin-21-jre
```

> **Note:** Debian's built-in `gh` package is older and lacks `gh attestation verify`. Install `gh` from GitHub's official apt repository.

```bash
# Official GitHub CLI (needed for `gh attestation verify`)
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
  -o /etc/apt/keyrings/githubcli-archive-keyring.gpg
chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
  > /etc/apt/sources.list.d/github-cli.list
apt-get update
apt-get install -y gh
gh attestation verify --help >/dev/null

# Install ORAS CLI v1.4.0 (verify exact tarball checksum, skipping .sbom.json lines)
ORAS_VER="1.4.0"
ORAS_ARCH="$(dpkg --print-architecture)"
ORAS_TARBALL="oras_${ORAS_VER}_linux_${ORAS_ARCH}.tar.gz"
TMP_ORAS="$(mktemp -d)"
curl -fsSL -o "${TMP_ORAS}/${ORAS_TARBALL}" \
  "https://github.com/oras-project/oras/releases/download/v${ORAS_VER}/${ORAS_TARBALL}"
curl -fsSL -o "${TMP_ORAS}/oras_checksums.txt" \
  "https://github.com/oras-project/oras/releases/download/v${ORAS_VER}/oras_${ORAS_VER}_checksums.txt"
(cd "$TMP_ORAS" && awk -v f="$ORAS_TARBALL" '$2 == f' oras_checksums.txt | sha256sum -c -)
tar -xzf "${TMP_ORAS}/${ORAS_TARBALL}" -C "$TMP_ORAS" oras
install -m 0755 -o root -g root "${TMP_ORAS}/oras" /usr/local/bin/oras
rm -rf "$TMP_ORAS"
```

### 2. Create Service User & Directory Layout

```bash
id -u multipaz-tools >/dev/null 2>&1 || \
  useradd --system --no-create-home --home-dir /var/lib/multipaz-tools --shell /usr/sbin/nologin multipaz-tools

install -d -m 0755 -o root -g root /opt/multipaz-tools /opt/multipaz-tools/bin /opt/multipaz-tools/releases
install -d -m 0700 -o root -g root /opt/multipaz-tools/state /opt/multipaz-tools/state/home
install -d -m 0750 -o multipaz-tools -g multipaz-tools /var/lib/multipaz-tools
install -d -m 0700 -o multipaz-tools -g multipaz-tools /var/lib/multipaz-tools/data
install -d -m 0750 -o root -g multipaz-tools /etc/multipaz-tools
```

### 3. Migrate Existing Persistent Data (Important!)

`ShortLinkStore` (`data/shortlinks.db`) and `ReaderCaService` (`data/verifier.db`, containing the 3 Reader Root CA private keys) store state relative to `WorkingDirectory`. Preserve them when migrating from an older setup:

```bash
systemctl stop <your-old-service-name>

cp -p /path/to/old/data/shortlinks.db /var/lib/multipaz-tools/data/shortlinks.db
cp -p /path/to/old/data/verifier.db /var/lib/multipaz-tools/data/verifier.db
# If you use a custom trusted_issuers.json, copy it too:
# cp -p /path/to/old/data/trusted_issuers.json /var/lib/multipaz-tools/data/trusted_issuers.json

chown -R multipaz-tools:multipaz-tools /var/lib/multipaz-tools
chmod 0700 /var/lib/multipaz-tools/data
chmod 0600 /var/lib/multipaz-tools/data/*.db
```

### 4. Install Configuration, Updater Script, and Systemd Units

From a checkout of `openwallet-foundation/multipaz`:

```bash
cp multipaz-tools/deploy/env.example /etc/multipaz-tools/env
chown root:multipaz-tools /etc/multipaz-tools/env
chmod 0640 /etc/multipaz-tools/env
# Review /etc/multipaz-tools/env (set PORT, TRUSTED_PROXIES, VERIFIER_TRUSTED_ISSUERS_FILE, etc.)

install -m 0755 -o root -g root multipaz-tools/deploy/update-multipaz-tools.sh /opt/multipaz-tools/bin/update-multipaz-tools.sh
install -m 0644 -o root -g root multipaz-tools/deploy/multipaz-tools.service /etc/systemd/system/multipaz-tools.service
install -m 0644 -o root -g root multipaz-tools/deploy/multipaz-tools-updater.service /etc/systemd/system/multipaz-tools-updater.service
install -m 0644 -o root -g root multipaz-tools/deploy/multipaz-tools-updater.timer /etc/systemd/system/multipaz-tools-updater.timer

systemctl daemon-reload
```

### 5. Dry-Run, Cut Over, and Enable the Timer

```bash
# 1. Verify pull, provenance attestation, and staging smoke test without modifying prod:
/opt/multipaz-tools/bin/update-multipaz-tools.sh --dry-run

# 2. Perform the first real deployment and start multipaz-tools.service:
/opt/multipaz-tools/bin/update-multipaz-tools.sh
systemctl enable multipaz-tools.service

# 3. Verify health endpoint, preserved Reader Root CA fingerprints, and systemd updater:
curl -s http://127.0.0.1:8012/healthz | jq .
curl -s http://127.0.0.1:8012/api/verifier/reader-roots | jq '.[].sha256Fingerprint'
systemctl start multipaz-tools-updater.service
journalctl -u multipaz-tools-updater.service -n 10 --no-pager

# 4. Enable automatic polling every 3 minutes:
systemctl enable --now multipaz-tools-updater.timer
```

---

## Day-2 Operations

- **Check service & updater logs:**
  ```bash
  journalctl -u multipaz-tools.service -n 50 --no-pager
  journalctl -u multipaz-tools-updater.service -n 50 --no-pager
  systemctl list-timers multipaz-tools-updater.timer
  ```
- **Force immediate update check:**
  ```bash
  systemctl start multipaz-tools-updater.service
  ```
- **Manual rollback to previous release:**
  ```bash
  /opt/multipaz-tools/bin/update-multipaz-tools.sh --rollback
  ```
- **Pin a specific commit tag and pause automatic upgrades:**
  ```bash
  touch /opt/multipaz-tools/state/pause-auto-deploy
  /opt/multipaz-tools/bin/update-multipaz-tools.sh --tag sha-0508595d --force
  # Later, resume automatic deployments:
  rm -f /opt/multipaz-tools/state/pause-auto-deploy
  ```
- **Test rollback path:** Run `--rollback` once after at least two deployments, confirm `/healthz` reports the previous commit SHA, then run `--force` (or wait for the next timer run after removing the digest from `/opt/multipaz-tools/state/failed-digests.txt`) to restore `main`.
- **Migrating after a GitHub organization transfer (e.g. OpenWallet Foundation → Linux Foundation Decentralized Trust):**
  1. Ensure the `multipaz-tools` package under the new GitHub organization remains **Public**.
  2. Set `GITHUB_REPO=<new-org>/multipaz` in `/etc/multipaz-tools/env` (before updating `update-multipaz-tools.sh` if the script default still names the old org) and run `systemctl start multipaz-tools-updater.service` to verify the next pull + Sigstore attestation verification succeeds against `<new-org>/multipaz`.
