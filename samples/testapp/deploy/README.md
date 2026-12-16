# Deploying `samples/testapp` APKs to `apps.multipaz.org/testapp/`

This directory contains the systemd units and pull-based updater script for automatically deploying verified `main` builds of `samples/testapp` (`blue` and `red` release APKs) published by [`.github/workflows/testapp-apk.yml`](../../../.github/workflows/testapp-apk.yml).

## How It Works

1. Every PR and commit to `main` builds both `:samples:testapp:assembleBlueRelease` and `:samples:testapp:assembleRedRelease`, verifies that both APKs are signed with the checked-in `samples/testapp/devkey.keystore` matching `multipaz-tools/server/src/main/resources/default_applinks.json`, and checks package IDs (`org.multipaz.testapp` / `org.multipaz.testapp.red`), version fields, and `tools.multipaz.org` App-Link manifest entries.
2. Verified `main` commits generate GitHub/Sigstore SLSA build provenance bundles (`actions/attest-build-provenance`) for both APKs and `metadata.json`, and push `multipaz-testapp-blue.apk`, `multipaz-testapp-red.apk`, `LATEST-VERSION.txt`, `metadata.json`, and all three `.sigstore.json` bundles to `ghcr.io/openwallet-foundation/multipaz/testapp-apks` tagged with `sha-<short>` and `main` (while pruning older `sha-*` versions beyond the newest 25).
3. Every 3 minutes, `multipaz-testapp-updater.timer` runs `update-testapp-apks.sh` on the `apps.multipaz.org` host:
   - Resolves `:main` digest via `oras` (fast no-op when already current).
   - Pulls the artifact by immutable `@sha256:...` digest, verifies SHA-256 checksums and ZIP archive integrity, and checks `LATEST-VERSION.txt` against `metadata.json`.
   - Cryptographically verifies all three Sigstore bundles and their statement subjects (`GH_TOKEN="" gh attestation verify --bundle ...`) pinned to `openwallet-foundation/multipaz`, workflow `.github/workflows/testapp-apk.yml`, `refs/heads/main`, the commit SHA, and GitHub-hosted runners.
   - Atomically copies `multipaz-testapp-blue-<version>.apk` and `multipaz-testapp-red-<version>.apk` into `WEBROOT_DIR` **before** atomically updating `LATEST-VERSION.txt`.
   - Retains the newest `KEEP_RELEASES` (default `5`) APK pairs on disk and prunes only older `multipaz-testapp-{blue,red}-*.apk` files (never touching subdirectories such as `WasmJs/`).

No GitHub PATs or SSH keys are stored on the server.

---

## One-Time GitHub Package Visibility Setup

After the first `main` merge completes the `publish` job in GitHub Actions:

1. Open the `testapp-apks` package under `openwallet-foundation` Packages (`https://github.com/orgs/openwallet-foundation/packages?repo_name=multipaz`).
2. Go to **Package settings** -> **Danger Zone** -> **Change visibility** -> **Public**.

Once public, `oras resolve` and `oras pull` work without authentication.

---

## Existing TestApp Users Notice

TestApp APKs were previously signed with a non-checked-in Google key (`9D:63:92:...`), whereas CI-built and local builds now use the checked-in `samples/testapp/devkey.keystore` (`9F:DE:77:...`). Existing installs on devices require a **one-time uninstall and reinstall** when switching to the new CI-published APK; subsequent upgrades install smoothly in place.

---

## Server Setup (`apps.multipaz.org`)

Run the following commands as `root` on the Debian/Ubuntu host (`34.171.251.69`).

### 1. Prerequisites (`jq`, `unzip`, `gh` >= 2.66, `oras` 1.4.0)

If `multipaz-tools` is already deployed on this host (see [`multipaz-tools/deploy/README.md`](../../../multipaz-tools/deploy/README.md)), `jq`, `gh`, and `oras` are already installed. Ensure `unzip` is installed as well:

```bash
apt-get update && apt-get install -y jq unzip
gh attestation verify --help >/dev/null
oras version
```

### 2. Create Directory Layout

```bash
install -d -m 0755 -o root -g root /opt/multipaz-testapp /opt/multipaz-testapp/bin /opt/multipaz-testapp/releases
install -d -m 0700 -o root -g root /opt/multipaz-testapp/state /opt/multipaz-testapp/state/home
install -d -m 0750 -o root -g root /etc/multipaz-testapp
```

### 3. Install Configuration, Updater Script, and Systemd Units

From a checkout of `openwallet-foundation/multipaz`:

```bash
cp samples/testapp/deploy/env.example /etc/multipaz-testapp/env
chown root:root /etc/multipaz-testapp/env
chmod 0640 /etc/multipaz-testapp/env
# Edit /etc/multipaz-testapp/env and set WEBROOT_DIR to the existing Apache testapp webroot!

install -m 0755 -o root -g root samples/testapp/deploy/update-testapp-apks.sh /opt/multipaz-testapp/bin/update-testapp-apks.sh
install -m 0644 -o root -g root samples/testapp/deploy/multipaz-testapp-updater.service /etc/systemd/system/multipaz-testapp-updater.service
install -m 0644 -o root -g root samples/testapp/deploy/multipaz-testapp-updater.timer /etc/systemd/system/multipaz-testapp-updater.timer

systemctl daemon-reload
```

### 4. Stop Any Legacy Upload Cron/Script, Dry-Run, Cut Over, and Enable the Timer

```bash
# 1. Verify pull, checksums, ZIP integrity, and Sigstore attestation without modifying webroot:
/opt/multipaz-testapp/bin/update-testapp-apks.sh --dry-run

# 2. Perform the first real deployment:
/opt/multipaz-testapp/bin/update-testapp-apks.sh

# 3. Verify LATEST-VERSION.txt and both APK URLs:
VER="$(cat /var/www/apps.multipaz.org/testapp/LATEST-VERSION.txt)"
curl -fsS https://apps.multipaz.org/testapp/LATEST-VERSION.txt
curl -fsSI "https://apps.multipaz.org/testapp/multipaz-testapp-blue-${VER}.apk"
curl -fsSI "https://apps.multipaz.org/testapp/multipaz-testapp-red-${VER}.apk"

# 4. Enable automatic polling every 3 minutes:
systemctl enable --now multipaz-testapp-updater.timer
```

---

## Day-2 Operations

- **Check updater logs and timer status:**
  ```bash
  journalctl -u multipaz-testapp-updater.service -n 50 --no-pager
  systemctl list-timers multipaz-testapp-updater.timer
  ```
- **Force immediate update check:**
  ```bash
  systemctl start multipaz-testapp-updater.service
  ```
- **Manual rollback to previous release:**
  ```bash
  /opt/multipaz-testapp/bin/update-testapp-apks.sh --rollback
  ```
- **Pin a specific commit tag and pause automatic upgrades:**
  ```bash
  touch /opt/multipaz-testapp/state/pause-auto-deploy
  /opt/multipaz-testapp/bin/update-testapp-apks.sh --tag sha-0508595d --force
  # Later, resume automatic deployments:
  rm -f /opt/multipaz-testapp/state/pause-auto-deploy
  ```
- **Migrating after a GitHub organization transfer (e.g. OpenWallet Foundation → Linux Foundation Decentralized Trust):**
  1. Ensure the `testapp-apks` package under the new GitHub organization remains **Public**.
  2. Set `GITHUB_REPO=<new-org>/multipaz` in `/etc/multipaz-testapp/env` (before updating `update-testapp-apks.sh` if the script default still names the old org) and run `systemctl start multipaz-testapp-updater.service` to verify the next pull + Sigstore attestation verification succeeds against `<new-org>/multipaz`.
