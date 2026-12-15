#!/usr/bin/env bash
set -euo pipefail

# Verified pull-based updater for multipaz-tools (tools.multipaz.org).
# Resolves the GHCR OCI artifact, verifies SHA-256 + GitHub/Sigstore SLSA build
# provenance offline/unauthenticated via --bundle, smoke-tests the candidate JAR
# in an isolated staging directory as an unprivileged user, atomically flips the
# current symlink, restarts systemd, and automatically rolls back on failure.

DEFAULT_GITHUB_REPO="openwallet-foundation/multipaz"
OCI_TAG="main"
SOURCE_REF="refs/heads/main"

APP_USER="multipaz-tools"
SERVICE_NAME="multipaz-tools.service"
BASE_DIR="/opt/multipaz-tools"
ENV_FILE="/etc/multipaz-tools/env"
KEEP_RELEASES=5

RELEASES_DIR="${BASE_DIR}/releases"
STATE_DIR="${BASE_DIR}/state"
UPDATER_HOME="${STATE_DIR}/home"
CURRENT_LINK="${BASE_DIR}/current"
PREV_LINK="${BASE_DIR}/previous"
LOCK_FILE="${STATE_DIR}/updater.lock"
CURRENT_DIGEST_FILE="${STATE_DIR}/current-digest"
FAILED_DIGESTS_FILE="${STATE_DIR}/failed-digests.txt"
FAILED_SHAS_FILE="${STATE_DIR}/failed-shas.txt"
PAUSE_FILE="${STATE_DIR}/pause-auto-deploy"

DRY_RUN=0
DO_ROLLBACK=0
FORCE=0
TAG_EXPLICIT=0

TMP_ROOT=""
STAGE_PID=""

log() {
  printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

err() {
  printf '[%s] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

usage() {
  cat <<'EOF'
Usage: update-multipaz-tools.sh [OPTIONS]

Options:
  --dry-run       Resolve, pull, verify provenance, and run the staging smoke
                  test without modifying /opt/multipaz-tools/current or restarting.
  --rollback      Switch /opt/multipaz-tools/current back to /opt/multipaz-tools/previous,
                  restart multipaz-tools.service, and verify /healthz.
  --tag <tag>     Deploy a specific OCI tag (default: main, e.g. sha-0508595d).
  --force         Re-deploy even if digest matches current, was previously marked
                  failed, or pause-auto-deploy exists.
  -h, --help      Show this help message.
EOF
}

stop_stage_process() {
  if [[ -n "$STAGE_PID" ]]; then
    kill -TERM -- "-${STAGE_PID}" 2>/dev/null || kill -TERM "$STAGE_PID" 2>/dev/null || true
    for _ in $(seq 1 20); do
      if ! kill -0 "$STAGE_PID" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$STAGE_PID" 2>/dev/null; then
      kill -KILL -- "-${STAGE_PID}" 2>/dev/null || kill -KILL "$STAGE_PID" 2>/dev/null || true
    fi
    wait "$STAGE_PID" 2>/dev/null || true
    STAGE_PID=""
  fi
}

cleanup() {
  stop_stage_process
  if [[ -n "$TMP_ROOT" && -d "$TMP_ROOT" ]]; then
    rm -rf "$TMP_ROOT"
  fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --rollback)
      DO_ROLLBACK=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --tag)
      if [[ $# -lt 2 || -z "$2" ]]; then
        err "--tag requires a non-empty value"
        exit 2
      fi
      OCI_TAG="$2"
      TAG_EXPLICIT=1
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      err "Unknown option: $1"
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$DO_ROLLBACK" -eq 1 && ( "$DRY_RUN" -eq 1 || "$TAG_EXPLICIT" -eq 1 ) ]]; then
  err "--rollback cannot be combined with --dry-run or --tag"
  exit 2
fi

if ! [[ "$OCI_TAG" =~ ^[A-Za-z0-9._-]+$ ]]; then
  err "Invalid --tag value '$OCI_TAG' (allowed: A-Z, a-z, 0-9, ., _, -)"
  exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
  err "This script must run as root (uses runuser and systemctl)."
  exit 1
fi

for cmd in oras gh jq curl sha256sum java flock runuser systemctl setsid mktemp readlink find sort cut date tr; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    err "Required command '$cmd' not found in PATH."
    exit 1
  fi
done

if ! gh attestation verify --help >/dev/null 2>&1; then
  err "'gh attestation verify' is unavailable; install official GitHub CLI >= 2.66."
  exit 1
fi

if ! id "$APP_USER" >/dev/null 2>&1; then
  err "System user '$APP_USER' does not exist."
  exit 1
fi

# Safely extract individual variables from systemd EnvironmentFile without sourcing it.
read_env_var() {
  local key="$1"
  local file="$2"
  [[ -r "$file" ]] || return 0
  local line="" val=""
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*($|[#;]) ]] && continue
    if [[ "$line" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      if [[ "${BASH_REMATCH[1]}" == "$key" ]]; then
        val="${BASH_REMATCH[2]}"
        val="${val#"${val%%[![:space:]]*}"}"
        val="${val%"${val##*[![:space:]]}"}"
        if [[ "$val" =~ ^\"(.*)\"$ || "$val" =~ ^\'(.*)\'$ ]]; then
          val="${BASH_REMATCH[1]}"
        fi
      fi
    fi
  done < "$file"
  printf '%s' "$val"
}

validate_port() {
  local name="$1"
  local val="$2"
  if ! [[ "$val" =~ ^[0-9]+$ ]] || [[ "$val" -lt 1 || "$val" -gt 65535 ]]; then
    err "Invalid $name value '$val' (expected integer in 1..65535)"
    exit 1
  fi
}

format_url_host() {
  local host="$1"
  if [[ "$host" == *:* && "$host" != \[*\] ]]; then
    printf '[%s]' "$host"
  else
    printf '%s' "$host"
  fi
}

atomic_symlink() {
  local target="$1"
  local link_path="$2"
  local tmp_link="${link_path}.tmp.$$"
  ln -sfn "$target" "$tmp_link"
  mv -Tf "$tmp_link" "$link_path"
}

atomic_write_file() {
  local content="$1"
  local dest="$2"
  local mode="${3:-0644}"
  local tmp_file
  tmp_file="$(mktemp "${dest}.tmp.XXXXXX")"
  printf '%s\n' "$content" > "$tmp_file"
  chmod "$mode" "$tmp_file"
  mv -Tf "$tmp_file" "$dest"
}

append_unique_line() {
  local value="$1"
  local file="$2"
  touch "$file"
  chmod 0600 "$file"
  if ! grep -Fxq "$value" "$file"; then
    printf '%s\n' "$value" >> "$file"
  fi
}

verify_bundle_and_epoch() {
  local jar_path="$1"
  local bundle_path="$2"
  local expected_git_sha="${3:-}"
  local verify_json="" verified_ts="" verified_epoch=""

  local -a cmd=(
    gh attestation verify "$jar_path"
    --bundle "$bundle_path"
    --repo "$GITHUB_REPO"
    --signer-workflow "$SIGNER_WORKFLOW"
    --source-ref "$SOURCE_REF"
    --deny-self-hosted-runners
    --format json
  )
  if [[ -n "$expected_git_sha" ]]; then
    cmd+=(--source-digest "$expected_git_sha")
  fi

  verify_json="$(GH_TOKEN="" GITHUB_TOKEN="" "${cmd[@]}")" || return 1
  verified_ts="$(jq -er '.[0].verificationResult.verifiedTimestamps[0].timestamp // empty' <<<"$verify_json" 2>/dev/null || true)"
  if [[ -z "$verified_ts" ]]; then
    err "Attestation verification result lacked a verified timestamp."
    return 1
  fi
  verified_epoch="$(date -u -d "$verified_ts" +%s 2>/dev/null || true)"
  if ! [[ "$verified_epoch" =~ ^[0-9]+$ ]]; then
    err "Failed to parse verified attestation timestamp '$verified_ts'."
    return 1
  fi
  printf '%s' "$verified_epoch"
}

probe_healthz() {
  local url_host="$1"
  local port="$2"
  local expected_sha="${3:-}"
  local attempts="${4:-40}"
  local watched_pid="${5:-}"
  local expected_version="${6:-}"
  local url="http://${url_host}:${port}/healthz"
  local body=""

  for _ in $(seq 1 "$attempts"); do
    if [[ -n "$watched_pid" ]] && ! kill -0 "$watched_pid" 2>/dev/null; then
      err "Staged server process (PID $watched_pid) exited prematurely."
      return 1
    fi
    if body="$(curl -gfsS --max-time 2 "$url" 2>/dev/null)"; then
      if [[ -n "$expected_sha" && -n "$expected_version" ]]; then
        if jq -e --arg sha "$expected_sha" --arg ver "$expected_version" \
          '.status == "ok" and .gitSha == $sha and .version == $ver' <<<"$body" >/dev/null 2>&1; then
          return 0
        fi
      elif [[ -n "$expected_sha" ]]; then
        if jq -e --arg sha "$expected_sha" '.status == "ok" and .gitSha == $sha' <<<"$body" >/dev/null 2>&1; then
          return 0
        fi
      else
        if jq -e '.status == "ok"' <<<"$body" >/dev/null 2>&1; then
          return 0
        fi
      fi
    fi
    sleep 0.5
  done
  return 1
}

verify_staging_endpoints() {
  local port="$1"
  local git_sha="$2"
  local app_version="$3"
  local stage_pid="$4"
  local base_url="http://127.0.0.1:${port}"
  local hdr_file="${TMP_ROOT}/stage.headers"
  local body_file="${TMP_ROOT}/stage.body"

  if ! probe_healthz "127.0.0.1" "$port" "$git_sha" 30 "$stage_pid" "$app_version"; then
    err "Staging server failed /healthz check for commit $git_sha."
    return 1
  fi

  local code=""
  code="$(curl -sS --max-time 5 -D "$hdr_file" -o "$body_file" -w '%{http_code}' "${base_url}/")"
  if [[ "$code" != "200" ]] || ! grep -Fq '<title>Multipaz Developer Tools</title>' "$body_file"; then
    err "Staging GET / failed (HTTP $code)."
    return 1
  fi
  if ! tr -d '\r' < "$hdr_file" | grep -qi '^content-security-policy:'; then
    err "Staging GET / missing Content-Security-Policy header."
    return 1
  fi

  code="$(curl -sS --max-time 5 -o "$body_file" -w '%{http_code}' "${base_url}/multipaz-tools.js")"
  if [[ "$code" != "200" ]] || [[ "$(wc -c < "$body_file")" -le 1000 ]]; then
    err "Staging GET /multipaz-tools.js failed or unexpectedly small (HTTP $code)."
    return 1
  fi

  code="$(curl -sS --max-time 5 -o "$body_file" -w '%{http_code}' "${base_url}/api/verifier/reader-roots")"
  if [[ "$code" != "200" ]] || ! jq -e '(map(.id) | sort) == ["mldsa65", "p384", "pqt"]' "$body_file" >/dev/null 2>&1; then
    err "Staging GET /api/verifier/reader-roots failed (HTTP $code)."
    return 1
  fi

  code="$(curl -sS --max-time 5 -o "$body_file" -w '%{http_code}' "${base_url}/api/verifier/trusted-issuers")"
  if [[ "$code" != "200" ]] || ! jq -e '(.trusted_issuers | type) == "array" and (.trusted_issuers | length) >= 1' "$body_file" >/dev/null 2>&1; then
    err "Staging GET /api/verifier/trusted-issuers failed (HTTP $code)."
    return 1
  fi

  code="$(curl -sS --max-time 5 -X POST -H "Content-Type: application/json" -d '{"path":"/cbor"}' -o "$body_file" -w '%{http_code}' "${base_url}/api/shorten")"
  local short_code=""
  short_code="$(jq -er '.shortCode' "$body_file" 2>/dev/null || true)"
  if [[ "$code" != "200" || -z "$short_code" ]]; then
    err "Staging POST /api/shorten failed (HTTP $code)."
    return 1
  fi

  code="$(curl -sS --max-time 5 -D "$hdr_file" -o /dev/null -w '%{http_code}' "${base_url}/s/${short_code}")"
  if [[ "$code" != "302" ]] || ! tr -d '\r' < "$hdr_file" | grep -qi '^location:[[:space:]]*/cbor$'; then
    err "Staging GET /s/${short_code} redirect check failed (HTTP $code)."
    return 1
  fi

  code="$(curl -sS --max-time 5 -o "$body_file" -w '%{http_code}' "${base_url}/.well-known/assetlinks.json")"
  if [[ "$code" != "200" ]] || ! jq -e 'type == "array" and any(.[]; .target.package_name == "org.multipaz.testapp") and any(.[]; .target.package_name == "org.multipaz.testapp.red")' "$body_file" >/dev/null 2>&1; then
    err "Staging GET /.well-known/assetlinks.json failed (HTTP $code)."
    return 1
  fi

  code="$(curl -sS --max-time 5 -o "$body_file" -w '%{http_code}' "${base_url}/.well-known/apple-app-site-association")"
  if [[ "$code" != "200" ]] || ! jq -e '(.applinks.details[0].appIDs | length) >= 1 and (.webcredentials.apps | length) >= 1' "$body_file" >/dev/null 2>&1; then
    err "Staging GET /.well-known/apple-app-site-association failed (HTTP $code)."
    return 1
  fi

  code="$(curl -sS --max-time 5 -D "$hdr_file" -o "$body_file" -w '%{http_code}' "${base_url}/redirect/org.multipaz.testapp/?code=smoke_secret&state=smoke_state")"
  if [[ "$code" != "200" ]] || ! tr -d '\r' < "$hdr_file" | grep -qi '^cache-control:.*no-store' || grep -Fq "smoke_secret" "$body_file"; then
    err "Staging GET /redirect/org.multipaz.testapp/ check failed (HTTP $code)."
    return 1
  fi
}

prune_releases() {
  local cur_target="" prev_target="" entry=""
  cur_target="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"
  prev_target="$(readlink -f "$PREV_LINK" 2>/dev/null || true)"

  local -a dirs=()
  while IFS= read -r entry; do
    [[ -n "$entry" ]] && dirs+=("$entry")
  done < <(find "$RELEASES_DIR" -mindepth 1 -maxdepth 1 -type d ! -name '.*' -printf '%T@ %p\n' | sort -rn | cut -d' ' -f2-)

  local kept=0 d=""
  for d in "${dirs[@]}"; do
    if [[ "$d" == "$cur_target" || "$d" == "$prev_target" ]]; then
      kept=$((kept + 1))
      continue
    fi
    if [[ "$kept" -lt "$KEEP_RELEASES" ]]; then
      kept=$((kept + 1))
      continue
    fi
    log "Pruning old release: $d"
    rm -rf "$d"
  done
}

install -d -m 0755 -o root -g root "$BASE_DIR" "$RELEASES_DIR"
install -d -m 0700 -o root -g root "$STATE_DIR" "$UPDATER_HOME"
export HOME="${HOME:-$UPDATER_HOME}"

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  log "Another updater instance is already running; exiting."
  exit 0
fi

RAW_HOST="$(read_env_var HOST "$ENV_FILE")"
RAW_PORT="$(read_env_var PORT "$ENV_FILE")"
RAW_STAGE_PORT="$(read_env_var STAGE_PORT "$ENV_FILE")"
RAW_GITHUB_REPO="$(read_env_var GITHUB_REPO "$ENV_FILE")"

GITHUB_REPO="${RAW_GITHUB_REPO:-$DEFAULT_GITHUB_REPO}"
if ! [[ "$GITHUB_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || [[ "$GITHUB_REPO" == *".."* ]]; then
  err "Invalid GITHUB_REPO value '$GITHUB_REPO' in $ENV_FILE (expected <owner>/<repo>)"
  exit 1
fi
GITHUB_REPO_LOWER="$(printf '%s' "$GITHUB_REPO" | tr '[:upper:]' '[:lower:]')"
OCI_REPO="ghcr.io/${GITHUB_REPO_LOWER}/multipaz-tools"
SIGNER_WORKFLOW="${GITHUB_REPO}/.github/workflows/multipaz-tools.yml"

LIVE_PORT="${RAW_PORT:-8012}"
STAGE_PORT="${RAW_STAGE_PORT:-18012}"
validate_port "PORT" "$LIVE_PORT"
validate_port "STAGE_PORT" "$STAGE_PORT"

case "$RAW_HOST" in
  ""|"0.0.0.0"|"::"|"[::]")
    LIVE_HOST="127.0.0.1"
    ;;
  *)
    LIVE_HOST="$RAW_HOST"
    ;;
esac
if ! [[ "$LIVE_HOST" =~ ^[]A-Za-z0-9._:[-]+$ ]]; then
  err "Invalid HOST value '$RAW_HOST' in $ENV_FILE"
  exit 1
fi
LIVE_URL_HOST="$(format_url_host "$LIVE_HOST")"

if [[ "$DO_ROLLBACK" -eq 1 ]]; then
  if [[ ! -L "$PREV_LINK" ]]; then
    err "No rollback target exists ($PREV_LINK missing)."
    exit 1
  fi
  PREV_TARGET="$(readlink -f "$PREV_LINK" 2>/dev/null || true)"
  if [[ -z "$PREV_TARGET" || ! -d "$PREV_TARGET" || ! -f "${PREV_TARGET}/server-all.jar" ]]; then
    err "Rollback target '$PREV_TARGET' is invalid or missing server-all.jar."
    exit 1
  fi
  OLD_CURRENT="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"

  log "Rolling back $CURRENT_LINK -> $PREV_TARGET"
  atomic_symlink "$PREV_TARGET" "$CURRENT_LINK"
  systemctl restart "$SERVICE_NAME"

  if ! probe_healthz "$LIVE_URL_HOST" "$LIVE_PORT" "" 40; then
    err "Service failed /healthz after rolling back to $PREV_TARGET!"
    exit 1
  fi

  if [[ -f "${PREV_TARGET}/.digest" ]]; then
    atomic_write_file "$(tr -d '[:space:]' < "${PREV_TARGET}/.digest")" "$CURRENT_DIGEST_FILE" 0600
  else
    rm -f "$CURRENT_DIGEST_FILE"
  fi

  if [[ -n "$OLD_CURRENT" && "$OLD_CURRENT" != "$PREV_TARGET" && -f "${OLD_CURRENT}/.digest" ]]; then
    OLD_DIGEST="$(tr -d '[:space:]' < "${OLD_CURRENT}/.digest")"
    if [[ -n "$OLD_DIGEST" ]]; then
      append_unique_line "$OLD_DIGEST" "$FAILED_DIGESTS_FILE"
      log "Marked rolled-back digest $OLD_DIGEST as skipped (use --force to re-deploy, or touch $PAUSE_FILE to pause auto-deploys)."
    fi
  fi

  log "Rollback succeeded and /healthz is healthy."
  exit 0
fi

if [[ "$FORCE" -ne 1 && "$DRY_RUN" -ne 1 && -e "$PAUSE_FILE" ]]; then
  log "Auto-deploy is paused ($PAUSE_FILE exists); exiting."
  exit 0
fi

DIGEST="$(oras resolve "${OCI_REPO}:${OCI_TAG}")"
if ! [[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  err "Unexpected digest returned by oras resolve for ${OCI_REPO}:${OCI_TAG}: '$DIGEST'"
  exit 1
fi

if [[ "$FORCE" -ne 1 && "$DRY_RUN" -ne 1 ]]; then
  if [[ -f "$CURRENT_DIGEST_FILE" ]] && [[ "$(tr -d '[:space:]' < "$CURRENT_DIGEST_FILE")" == "$DIGEST" ]] && [[ -f "${CURRENT_LINK}/server-all.jar" ]]; then
    log "Already running verified digest $DIGEST."
    exit 0
  fi
  if [[ -f "$FAILED_DIGESTS_FILE" ]] && grep -Fxq "$DIGEST" "$FAILED_DIGESTS_FILE"; then
    log "Skipping previously failed digest $DIGEST (use --force to retry)."
    exit 0
  fi
fi

if [[ "$STAGE_PORT" == "$LIVE_PORT" ]]; then
  err "STAGE_PORT ($STAGE_PORT) must differ from PORT ($LIVE_PORT)."
  exit 1
fi

TMP_ROOT="$(mktemp -d /tmp/multipaz-tools-update.XXXXXX)"
chmod 0711 "$TMP_ROOT"
PULL_DIR="${TMP_ROOT}/pull"
STAGE_JAR_DIR="${TMP_ROOT}/stage-jar"
STAGE_WORKDIR="${TMP_ROOT}/stage"
STAGE_LOG="${TMP_ROOT}/stage.log"
mkdir -p "$PULL_DIR" "$STAGE_JAR_DIR" "$STAGE_WORKDIR"
chmod 0700 "$PULL_DIR"
chmod 0755 "$STAGE_JAR_DIR"
chown "${APP_USER}:${APP_USER}" "$STAGE_WORKDIR"
chmod 0700 "$STAGE_WORKDIR"
: > "$STAGE_LOG"
chmod 0600 "$STAGE_LOG"

log "Pulling ${OCI_REPO}@${DIGEST}"
oras pull "${OCI_REPO}@${DIGEST}" --output "$PULL_DIR" >/dev/null

for req in server-all.jar metadata.json server-all.jar.sigstore.json; do
  if [[ ! -f "${PULL_DIR}/${req}" || -L "${PULL_DIR}/${req}" ]]; then
    err "Pulled artifact missing regular file '$req'."
    exit 1
  fi
done

GIT_SHA="$(jq -er '.gitSha' "${PULL_DIR}/metadata.json")"
APP_VERSION="$(jq -er '.version' "${PULL_DIR}/metadata.json")"
META_SHA256="$(jq -er '.jarSha256' "${PULL_DIR}/metadata.json")"

if ! [[ "$GIT_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  err "Invalid gitSha in metadata.json: '$GIT_SHA'"
  exit 1
fi
if ! [[ "$APP_VERSION" =~ ^[A-Za-z0-9._+-]+$ ]]; then
  err "Invalid version in metadata.json: '$APP_VERSION'"
  exit 1
fi
if ! [[ "$META_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
  err "Invalid jarSha256 in metadata.json: '$META_SHA256'"
  exit 1
fi

ACTUAL_SHA256="$(sha256sum "${PULL_DIR}/server-all.jar" | awk '{print $1}')"
if [[ "$ACTUAL_SHA256" != "$META_SHA256" ]]; then
  err "JAR SHA-256 mismatch: expected $META_SHA256, got $ACTUAL_SHA256."
  exit 1
fi

if [[ "$FORCE" -ne 1 && "$DRY_RUN" -ne 1 && -f "$FAILED_SHAS_FILE" ]] && grep -Fxq "$GIT_SHA" "$FAILED_SHAS_FILE"; then
  log "Skipping previously failed commit $GIT_SHA (use --force to retry)."
  exit 0
fi

log "Verifying Sigstore/SLSA build provenance for commit $GIT_SHA..."
CANDIDATE_EPOCH="$(verify_bundle_and_epoch "${PULL_DIR}/server-all.jar" "${PULL_DIR}/server-all.jar.sigstore.json" "$GIT_SHA")" || {
  err "Provenance verification failed for commit $GIT_SHA."
  exit 1
}
log "Provenance verification succeeded (verified timestamp epoch=${CANDIDATE_EPOCH})."

if [[ "$OCI_TAG" == "main" && "$FORCE" -ne 1 ]]; then
  CURRENT_TARGET="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"
  if [[ -n "$CURRENT_TARGET" && -f "${CURRENT_TARGET}/server-all.jar" ]]; then
    CURRENT_EPOCH=""
    if [[ -f "${CURRENT_TARGET}/.verified-epoch" ]]; then
      CURRENT_EPOCH="$(tr -d '[:space:]' < "${CURRENT_TARGET}/.verified-epoch")"
    elif [[ -f "${CURRENT_TARGET}/server-all.jar.sigstore.json" ]]; then
      CURRENT_EPOCH="$(verify_bundle_and_epoch "${CURRENT_TARGET}/server-all.jar" "${CURRENT_TARGET}/server-all.jar.sigstore.json" || true)"
    fi
    if ! [[ "$CURRENT_EPOCH" =~ ^[0-9]+$ ]]; then
      err "Refusing automatic :main update: current release (${CURRENT_TARGET}) lacks a verifiable timestamp (pass --force to override)."
      exit 1
    fi
    if [[ "$CANDIDATE_EPOCH" -lt "$CURRENT_EPOCH" ]]; then
      err "Refusing automatic :main downgrade: candidate timestamp ($CANDIDATE_EPOCH) is older than current ($CURRENT_EPOCH). Pass --tag <tag> or --force for an intentional downgrade."
      exit 1
    fi
  fi
fi

log "Running pre-flight staging smoke test on 127.0.0.1:${STAGE_PORT} as ${APP_USER}..."
cp "${PULL_DIR}/server-all.jar" "${STAGE_JAR_DIR}/server-all.jar"
chmod 0644 "${STAGE_JAR_DIR}/server-all.jar"

setsid runuser -u "$APP_USER" -- bash -c \
  'cd "$1" && exec env -i PATH=/usr/local/bin:/usr/bin:/bin HOST=127.0.0.1 PORT="$3" /usr/bin/java -Xmx512m -XX:+ExitOnOutOfMemoryError -jar "$2"' \
  _ "$STAGE_WORKDIR" "${STAGE_JAR_DIR}/server-all.jar" "$STAGE_PORT" >"$STAGE_LOG" 2>&1 &
STAGE_PID=$!

if ! verify_staging_endpoints "$STAGE_PORT" "$GIT_SHA" "$APP_VERSION" "$STAGE_PID"; then
  err "Staging smoke test failed; last 50 log lines:"
  tail -n 50 "$STAGE_LOG" >&2 || true
  if [[ "$DRY_RUN" -ne 1 ]]; then
    append_unique_line "$DIGEST" "$FAILED_DIGESTS_FILE"
    append_unique_line "$GIT_SHA" "$FAILED_SHAS_FILE"
  fi
  exit 1
fi
stop_stage_process
log "Staging smoke test passed."

if [[ "$DRY_RUN" -eq 1 ]]; then
  log "Dry run succeeded: version=${APP_VERSION}, gitSha=${GIT_SHA}, digest=${DIGEST}."
  exit 0
fi

RELEASE_NAME="${GIT_SHA}-${DIGEST:7:12}"
RELEASE_DIR="${RELEASES_DIR}/${RELEASE_NAME}"
TMP_RELEASE_DIR="${RELEASES_DIR}/.${RELEASE_NAME}.tmp.$$"

rm -rf "$TMP_RELEASE_DIR"
mkdir -p "$TMP_RELEASE_DIR"
cp "${PULL_DIR}/server-all.jar" "${TMP_RELEASE_DIR}/server-all.jar"
cp "${PULL_DIR}/metadata.json" "${TMP_RELEASE_DIR}/metadata.json"
cp "${PULL_DIR}/server-all.jar.sigstore.json" "${TMP_RELEASE_DIR}/server-all.jar.sigstore.json"
printf '%s\n' "$DIGEST" > "${TMP_RELEASE_DIR}/.digest"
printf '%s\n' "$CANDIDATE_EPOCH" > "${TMP_RELEASE_DIR}/.verified-epoch"
chown -R "root:${APP_USER}" "$TMP_RELEASE_DIR"
chmod 0755 "$TMP_RELEASE_DIR"
chmod 0644 "${TMP_RELEASE_DIR}/server-all.jar" \
  "${TMP_RELEASE_DIR}/metadata.json" \
  "${TMP_RELEASE_DIR}/server-all.jar.sigstore.json" \
  "${TMP_RELEASE_DIR}/.digest" \
  "${TMP_RELEASE_DIR}/.verified-epoch"

PREV_TARGET="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"
PREV_LINK_TARGET="$(readlink -f "$PREV_LINK" 2>/dev/null || true)"

if [[ -d "$RELEASE_DIR" ]]; then
  if [[ "$RELEASE_DIR" == "$PREV_TARGET" || "$RELEASE_DIR" == "$PREV_LINK_TARGET" ]]; then
    # Running or rollback directory shares exact commit+digest; re-create with unique timestamp suffix.
    RELEASE_DIR="${RELEASES_DIR}/${RELEASE_NAME}-$(date -u +%Y%m%dT%H%M%SZ)"
  else
    rm -rf "$RELEASE_DIR"
  fi
fi

mv -T "$TMP_RELEASE_DIR" "$RELEASE_DIR"

if [[ -n "$PREV_TARGET" && -d "$PREV_TARGET" && "$PREV_TARGET" != "$RELEASE_DIR" ]]; then
  atomic_symlink "$PREV_TARGET" "$PREV_LINK"
fi
atomic_symlink "$RELEASE_DIR" "$CURRENT_LINK"

log "Restarting ${SERVICE_NAME} for version ${APP_VERSION} (${GIT_SHA:0:8})..."
if ! systemctl restart "$SERVICE_NAME" || ! probe_healthz "$LIVE_URL_HOST" "$LIVE_PORT" "$GIT_SHA" 40; then
  err "Live /healthz verification failed after cutover to ${RELEASE_DIR}; initiating automatic rollback."
  append_unique_line "$DIGEST" "$FAILED_DIGESTS_FILE"
  append_unique_line "$GIT_SHA" "$FAILED_SHAS_FILE"

  if [[ -n "$PREV_TARGET" && -d "$PREV_TARGET" && -f "${PREV_TARGET}/server-all.jar" ]]; then
    atomic_symlink "$PREV_TARGET" "$CURRENT_LINK"
    if systemctl restart "$SERVICE_NAME" && probe_healthz "$LIVE_URL_HOST" "$LIVE_PORT" "" 40; then
      err "Automatic rollback to ${PREV_TARGET} succeeded."
    else
      err "CRITICAL: Automatic rollback to ${PREV_TARGET} also failed! Inspect journalctl -u ${SERVICE_NAME}."
    fi
  else
    rm -f "$CURRENT_LINK"
    err "No previous symlinked release available to roll back to."
  fi
  exit 1
fi

atomic_write_file "$DIGEST" "$CURRENT_DIGEST_FILE" 0600
prune_releases
log "Deployment succeeded: version=${APP_VERSION}, gitSha=${GIT_SHA}, digest=${DIGEST}."
