#!/usr/bin/env bash
set -euo pipefail

# Verified pull-based updater for Multipaz TestApp release APKs (apps.multipaz.org/testapp).
# Resolves the GHCR OCI artifact, verifies SHA-256 + ZIP integrity + GitHub/Sigstore SLSA
# build provenance offline/unauthenticated via --bundle on both blue and red APKs,
# atomically installs the APKs before updating LATEST-VERSION.txt, and prunes old APK versions
# without touching subdirectories such as WasmJs/.

DEFAULT_GITHUB_REPO="openwallet-foundation/multipaz"
OCI_TAG="main"
SOURCE_REF="refs/heads/main"

BASE_DIR="/opt/multipaz-testapp"
ENV_FILE="/etc/multipaz-testapp/env"
DEFAULT_WEBROOT_DIR="/var/www/apps.multipaz.org/testapp"
DEFAULT_KEEP_RELEASES=5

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
STAGE_TMP_BLUE=""
STAGE_TMP_RED=""
TMP_RELEASE_DIR=""

log() {
  printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

err() {
  printf '[%s] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

usage() {
  cat <<'EOF'
Usage: update-testapp-apks.sh [OPTIONS]

Options:
  --dry-run       Resolve, pull, verify checksums/APKs/Sigstore provenance without
                  modifying WEBROOT_DIR or /opt/multipaz-testapp/current.
  --rollback      Switch LATEST-VERSION.txt back to /opt/multipaz-testapp/previous
                  after verifying its blue and red APKs are intact in WEBROOT_DIR.
  --tag <tag>     Deploy a specific OCI tag (default: main, e.g. sha-0508595d).
  --force         Re-deploy even if digest matches current, was previously marked
                  failed, or pause-auto-deploy exists.
  -h, --help      Show this help message.
EOF
}

cleanup() {
  if [[ -n "$STAGE_TMP_BLUE" && -e "$STAGE_TMP_BLUE" ]]; then
    rm -f "$STAGE_TMP_BLUE"
  fi
  if [[ -n "$STAGE_TMP_RED" && -e "$STAGE_TMP_RED" ]]; then
    rm -f "$STAGE_TMP_RED"
  fi
  if [[ -n "$TMP_RELEASE_DIR" && -d "$TMP_RELEASE_DIR" ]]; then
    rm -rf "$TMP_RELEASE_DIR"
  fi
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
  err "This script must run as root."
  exit 1
fi

for cmd in oras gh jq sha256sum unzip flock mktemp readlink find sort cut date tr awk grep id getent; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    err "Required command '$cmd' not found in PATH."
    exit 1
  fi
done

if ! gh attestation verify --help >/dev/null 2>&1; then
  err "'gh attestation verify' is unavailable; install official GitHub CLI >= 2.66."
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
  local owner="${4:-}"
  local group="${5:-}"
  local tmp_file
  tmp_file="$(mktemp "${dest}.tmp.XXXXXX")"
  printf '%s\n' "$content" > "$tmp_file"
  chmod "$mode" "$tmp_file"
  if [[ -n "$owner" && -n "$group" ]]; then
    chown "${owner}:${group}" "$tmp_file"
  elif [[ -n "$owner" ]]; then
    chown "$owner" "$tmp_file"
  elif [[ -n "$group" ]]; then
    chown ":${group}" "$tmp_file"
  fi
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
  local artifact_path="$1"
  local bundle_path="$2"
  local expected_git_sha="${3:-}"
  local expected_subject_name="${4:-}"
  local verify_json="" verified_ts="" verified_epoch="" actual_sha256=""

  actual_sha256="$(sha256sum "$artifact_path" | awk '{print tolower($1)}')"

  local -a cmd=(
    gh attestation verify "$artifact_path"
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
  if [[ -n "$expected_subject_name" ]]; then
    if ! jq -e \
      --arg name "$expected_subject_name" \
      --arg sha "$actual_sha256" \
      '[.[0].verificationResult.statement.subject[]? | select(((.name // "") | split("/") | last) == $name and ((.digest.sha256 // "") | ascii_downcase) == $sha)] | length > 0' \
      <<<"$verify_json" >/dev/null 2>&1; then
      err "Attestation statement subject mismatch for $artifact_path (expected subject=$expected_subject_name, sha256=$actual_sha256)."
      return 1
    fi
  fi
  verified_ts="$(jq -er '.[0].verificationResult.verifiedTimestamps[0].timestamp // empty' <<<"$verify_json" 2>/dev/null || true)"
  if [[ -z "$verified_ts" ]]; then
    err "Attestation verification result lacked a verified timestamp for $artifact_path."
    return 1
  fi
  verified_epoch="$(date -u -d "$verified_ts" +%s 2>/dev/null || true)"
  if ! [[ "$verified_epoch" =~ ^[0-9]+$ ]]; then
    err "Failed to parse verified attestation timestamp '$verified_ts'."
    return 1
  fi
  printf '%s' "$verified_epoch"
}

validate_version_string() {
  local ver="$1"
  [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)*$ ]]
}

verify_webroot_apk() {
  local apk_path="$1"
  local expected_sha256="$2"
  if [[ ! -f "$apk_path" || -L "$apk_path" ]]; then
    return 1
  fi
  local actual_sha256
  actual_sha256="$(sha256sum "$apk_path" | awk '{print $1}')"
  [[ "$actual_sha256" == "$expected_sha256" ]]
}

apply_ownership() {
  local path="$1"
  if [[ -n "$WEB_OWNER" && -n "$WEB_GROUP" ]]; then
    chown "${WEB_OWNER}:${WEB_GROUP}" "$path"
  elif [[ -n "$WEB_OWNER" ]]; then
    chown "$WEB_OWNER" "$path"
  elif [[ -n "$WEB_GROUP" ]]; then
    chown ":${WEB_GROUP}" "$path"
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

  local -A keep_apks=()
  local kept=0 d="" ver=""
  for d in "${dirs[@]}"; do
    local preserve=0
    if [[ "$d" == "$cur_target" || "$d" == "$prev_target" ]]; then
      preserve=1
      kept=$((kept + 1))
    elif [[ "$kept" -lt "$KEEP_RELEASES" ]]; then
      preserve=1
      kept=$((kept + 1))
    fi

    if [[ "$preserve" -eq 1 ]]; then
      if [[ -f "${d}/LATEST-VERSION.txt" ]]; then
        ver="$(tr -d '[:space:]' < "${d}/LATEST-VERSION.txt")"
        if validate_version_string "$ver"; then
          keep_apks["multipaz-testapp-blue-${ver}.apk"]=1
          keep_apks["multipaz-testapp-red-${ver}.apk"]=1
        fi
      fi
    else
      log "Pruning old release metadata: $d"
      rm -rf "$d"
    fi
  done

  # Never delete directories or unrelated files in WEBROOT_DIR (such as WasmJs/).
  local apk_file="" apk_name=""
  while IFS= read -r apk_file; do
    [[ -n "$apk_file" ]] || continue
    apk_name="${apk_file##*/}"
    if [[ "$apk_name" =~ ^multipaz-testapp-(blue|red)-[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)*\.apk$ ]]; then
      if [[ -z "${keep_apks[$apk_name]+x}" ]]; then
        log "Pruning old APK from webroot: $apk_name"
        rm -f "$apk_file"
      fi
    fi
  done < <(find "$WEBROOT_DIR" -maxdepth 1 -type f \( -name 'multipaz-testapp-blue-*.apk' -o -name 'multipaz-testapp-red-*.apk' \))
}

install -d -m 0755 -o root -g root "$BASE_DIR" "$RELEASES_DIR"
install -d -m 0700 -o root -g root "$STATE_DIR" "$UPDATER_HOME"
export HOME="${HOME:-$UPDATER_HOME}"

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  log "Another updater instance is already running; exiting."
  exit 0
fi

RAW_WEBROOT_DIR="$(read_env_var WEBROOT_DIR "$ENV_FILE")"
RAW_WEB_OWNER="$(read_env_var WEB_OWNER "$ENV_FILE")"
RAW_WEB_GROUP="$(read_env_var WEB_GROUP "$ENV_FILE")"
RAW_GITHUB_REPO="$(read_env_var GITHUB_REPO "$ENV_FILE")"
RAW_KEEP_RELEASES="$(read_env_var KEEP_RELEASES "$ENV_FILE")"

WEBROOT_DIR="${RAW_WEBROOT_DIR:-$DEFAULT_WEBROOT_DIR}"
WEBROOT_DIR="${WEBROOT_DIR%/}"
if [[ -z "$WEBROOT_DIR" || "$WEBROOT_DIR" != /* || "$WEBROOT_DIR" == *".."* || "$WEBROOT_DIR" =~ [[:space:]] ]]; then
  err "Invalid WEBROOT_DIR value '${RAW_WEBROOT_DIR:-}' in $ENV_FILE"
  exit 1
fi
if [[ ! -d "$WEBROOT_DIR" ]]; then
  err "WEBROOT_DIR does not exist or is not a directory: $WEBROOT_DIR"
  exit 1
fi
CANONICAL_WEBROOT="$(readlink -f "$WEBROOT_DIR" 2>/dev/null || true)"
if [[ -z "$CANONICAL_WEBROOT" || "$CANONICAL_WEBROOT" == "/" ]]; then
  err "Refusing invalid resolved WEBROOT_DIR: '$CANONICAL_WEBROOT'"
  exit 1
fi

WEB_OWNER="$RAW_WEB_OWNER"
WEB_GROUP="$RAW_WEB_GROUP"
if [[ -n "$WEB_OWNER" ]]; then
  if ! [[ "$WEB_OWNER" =~ ^[A-Za-z0-9_.-]+$ ]] || ! id "$WEB_OWNER" >/dev/null 2>&1; then
    err "Invalid WEB_OWNER '$WEB_OWNER' in $ENV_FILE"
    exit 1
  fi
fi
if [[ -n "$WEB_GROUP" ]]; then
  if ! [[ "$WEB_GROUP" =~ ^[A-Za-z0-9_.-]+$ ]] || ! getent group "$WEB_GROUP" >/dev/null 2>&1; then
    err "Invalid WEB_GROUP '$WEB_GROUP' in $ENV_FILE"
    exit 1
  fi
fi

GITHUB_REPO="${RAW_GITHUB_REPO:-$DEFAULT_GITHUB_REPO}"
if ! [[ "$GITHUB_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || [[ "$GITHUB_REPO" == *".."* ]]; then
  err "Invalid GITHUB_REPO value '$GITHUB_REPO' in $ENV_FILE (expected <owner>/<repo>)"
  exit 1
fi
GITHUB_REPO_LOWER="$(printf '%s' "$GITHUB_REPO" | tr '[:upper:]' '[:lower:]')"
OCI_REPO="ghcr.io/${GITHUB_REPO_LOWER}/testapp-apks"
SIGNER_WORKFLOW="${GITHUB_REPO}/.github/workflows/testapp-apk.yml"

KEEP_RELEASES="${RAW_KEEP_RELEASES:-$DEFAULT_KEEP_RELEASES}"
if ! [[ "$KEEP_RELEASES" =~ ^[0-9]+$ ]] || [[ "$KEEP_RELEASES" -lt 2 || "$KEEP_RELEASES" -gt 100 ]]; then
  err "Invalid KEEP_RELEASES value '$KEEP_RELEASES' in $ENV_FILE (expected integer in 2..100)"
  exit 1
fi

if [[ "$DO_ROLLBACK" -eq 1 ]]; then
  if [[ ! -L "$PREV_LINK" ]]; then
    err "No rollback target exists ($PREV_LINK missing)."
    exit 1
  fi
  PREV_TARGET="$(readlink -f "$PREV_LINK" 2>/dev/null || true)"
  if [[ -z "$PREV_TARGET" || ! -d "$PREV_TARGET" || ! -f "${PREV_TARGET}/metadata.json" || ! -f "${PREV_TARGET}/LATEST-VERSION.txt" ]]; then
    err "Rollback target '$PREV_TARGET' is invalid or missing metadata."
    exit 1
  fi
  PREV_VER="$(tr -d '[:space:]' < "${PREV_TARGET}/LATEST-VERSION.txt")"
  if ! validate_version_string "$PREV_VER"; then
    err "Rollback target version '$PREV_VER' is invalid."
    exit 1
  fi
  PREV_BLUE_SHA="$(jq -er '.blueApkSha256' "${PREV_TARGET}/metadata.json")"
  PREV_RED_SHA="$(jq -er '.redApkSha256' "${PREV_TARGET}/metadata.json")"
  PREV_BLUE_APK="${WEBROOT_DIR}/multipaz-testapp-blue-${PREV_VER}.apk"
  PREV_RED_APK="${WEBROOT_DIR}/multipaz-testapp-red-${PREV_VER}.apk"
  if ! verify_webroot_apk "$PREV_BLUE_APK" "$PREV_BLUE_SHA"; then
    err "Rollback target blue APK missing or checksum mismatch: $PREV_BLUE_APK"
    exit 1
  fi
  if ! verify_webroot_apk "$PREV_RED_APK" "$PREV_RED_SHA"; then
    err "Rollback target red APK missing or checksum mismatch: $PREV_RED_APK"
    exit 1
  fi

  OLD_CURRENT="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"
  log "Rolling back ${WEBROOT_DIR}/LATEST-VERSION.txt -> ${PREV_VER} (${PREV_TARGET})"
  atomic_write_file "$PREV_VER" "${WEBROOT_DIR}/LATEST-VERSION.txt" 0644 "$WEB_OWNER" "$WEB_GROUP"
  atomic_symlink "$PREV_TARGET" "$CURRENT_LINK"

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

  log "Rollback succeeded: active version is now $PREV_VER."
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
  if [[ -f "$CURRENT_DIGEST_FILE" ]] && [[ "$(tr -d '[:space:]' < "$CURRENT_DIGEST_FILE")" == "$DIGEST" ]] && [[ -L "$CURRENT_LINK" ]]; then
    CUR_DIR="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"
    if [[ -n "$CUR_DIR" && -f "${CUR_DIR}/LATEST-VERSION.txt" && -f "${CUR_DIR}/metadata.json" ]]; then
      CUR_VER="$(tr -d '[:space:]' < "${CUR_DIR}/LATEST-VERSION.txt")"
      CUR_BLUE_SHA="$(jq -er '.blueApkSha256' "${CUR_DIR}/metadata.json" 2>/dev/null || true)"
      CUR_RED_SHA="$(jq -er '.redApkSha256' "${CUR_DIR}/metadata.json" 2>/dev/null || true)"
      LIVE_VER="$(tr -d '[:space:]' < "${WEBROOT_DIR}/LATEST-VERSION.txt" 2>/dev/null || true)"
      if [[ "$LIVE_VER" == "$CUR_VER" ]] \
        && verify_webroot_apk "${WEBROOT_DIR}/multipaz-testapp-blue-${CUR_VER}.apk" "$CUR_BLUE_SHA" \
        && verify_webroot_apk "${WEBROOT_DIR}/multipaz-testapp-red-${CUR_VER}.apk" "$CUR_RED_SHA"; then
        log "Already serving verified digest $DIGEST (version $CUR_VER)."
        exit 0
      fi
    fi
  fi
  if [[ -f "$FAILED_DIGESTS_FILE" ]] && grep -Fxq "$DIGEST" "$FAILED_DIGESTS_FILE"; then
    log "Skipping previously failed digest $DIGEST (use --force to retry)."
    exit 0
  fi
fi

TMP_ROOT="$(mktemp -d /tmp/multipaz-testapp-update.XXXXXX)"
chmod 0700 "$TMP_ROOT"
PULL_DIR="${TMP_ROOT}/pull"
mkdir -p "$PULL_DIR"
chmod 0700 "$PULL_DIR"

log "Pulling ${OCI_REPO}@${DIGEST}"
oras pull "${OCI_REPO}@${DIGEST}" --output "$PULL_DIR" >/dev/null

for req in \
  multipaz-testapp-blue.apk \
  multipaz-testapp-red.apk \
  LATEST-VERSION.txt \
  metadata.json \
  multipaz-testapp-blue.apk.sigstore.json \
  multipaz-testapp-red.apk.sigstore.json \
  metadata.json.sigstore.json; do
  if [[ ! -f "${PULL_DIR}/${req}" || -L "${PULL_DIR}/${req}" ]]; then
    err "Pulled artifact missing regular file '$req'."
    exit 1
  fi
done

GIT_SHA="$(jq -er '.gitSha' "${PULL_DIR}/metadata.json")"
if ! [[ "$GIT_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  err "Invalid gitSha in metadata.json: '$GIT_SHA'"
  exit 1
fi

if [[ "$FORCE" -ne 1 && "$DRY_RUN" -ne 1 && -f "$FAILED_SHAS_FILE" ]] && grep -Fxq "$GIT_SHA" "$FAILED_SHAS_FILE"; then
  log "Skipping previously failed commit $GIT_SHA (use --force to retry)."
  exit 0
fi

log "Verifying Sigstore/SLSA build provenance for metadata.json, blue APK, and red APK (commit $GIT_SHA)..."
META_EPOCH="$(verify_bundle_and_epoch "${PULL_DIR}/metadata.json" "${PULL_DIR}/metadata.json.sigstore.json" "$GIT_SHA" "metadata.json")" || {
  err "Provenance verification failed for metadata.json (commit $GIT_SHA)."
  exit 1
}

APP_VERSION="$(jq -er '.version' "${PULL_DIR}/metadata.json")"
BLUE_SHA256="$(jq -er '.blueApkSha256' "${PULL_DIR}/metadata.json")"
RED_SHA256="$(jq -er '.redApkSha256' "${PULL_DIR}/metadata.json")"
BLUE_FILENAME="$(jq -er '.blueApkFilename' "${PULL_DIR}/metadata.json")"
RED_FILENAME="$(jq -er '.redApkFilename' "${PULL_DIR}/metadata.json")"
LATEST_VERSION_TXT="$(tr -d '[:space:]' < "${PULL_DIR}/LATEST-VERSION.txt")"

if ! validate_version_string "$APP_VERSION"; then
  err "Invalid version in metadata.json: '$APP_VERSION'"
  exit 1
fi
if [[ "$LATEST_VERSION_TXT" != "$APP_VERSION" ]]; then
  err "LATEST-VERSION.txt ('$LATEST_VERSION_TXT') does not match metadata.json version ('$APP_VERSION')."
  exit 1
fi
if ! [[ "$BLUE_SHA256" =~ ^[0-9a-f]{64}$ ]] || ! [[ "$RED_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
  err "Invalid APK SHA-256 checksum in metadata.json."
  exit 1
fi
if [[ "$BLUE_FILENAME" != "multipaz-testapp-blue-${APP_VERSION}.apk" ]]; then
  err "Unexpected blueApkFilename '$BLUE_FILENAME' in metadata.json."
  exit 1
fi
if [[ "$RED_FILENAME" != "multipaz-testapp-red-${APP_VERSION}.apk" ]]; then
  err "Unexpected redApkFilename '$RED_FILENAME' in metadata.json."
  exit 1
fi

ACTUAL_BLUE_SHA256="$(sha256sum "${PULL_DIR}/multipaz-testapp-blue.apk" | awk '{print $1}')"
ACTUAL_RED_SHA256="$(sha256sum "${PULL_DIR}/multipaz-testapp-red.apk" | awk '{print $1}')"
if [[ "$ACTUAL_BLUE_SHA256" != "$BLUE_SHA256" ]]; then
  err "Blue APK SHA-256 mismatch: expected $BLUE_SHA256, got $ACTUAL_BLUE_SHA256."
  exit 1
fi
if [[ "$ACTUAL_RED_SHA256" != "$RED_SHA256" ]]; then
  err "Red APK SHA-256 mismatch: expected $RED_SHA256, got $ACTUAL_RED_SHA256."
  exit 1
fi

if [[ ! -s "${PULL_DIR}/multipaz-testapp-blue.apk" ]] || ! unzip -tqq "${PULL_DIR}/multipaz-testapp-blue.apk"; then
  err "Pulled blue APK failed ZIP archive integrity check."
  exit 1
fi
if [[ ! -s "${PULL_DIR}/multipaz-testapp-red.apk" ]] || ! unzip -tqq "${PULL_DIR}/multipaz-testapp-red.apk"; then
  err "Pulled red APK failed ZIP archive integrity check."
  exit 1
fi

BLUE_EPOCH="$(verify_bundle_and_epoch "${PULL_DIR}/multipaz-testapp-blue.apk" "${PULL_DIR}/multipaz-testapp-blue.apk.sigstore.json" "$GIT_SHA" "multipaz-testapp-blue.apk")" || {
  err "Provenance verification failed for blue APK (commit $GIT_SHA)."
  exit 1
}
RED_EPOCH="$(verify_bundle_and_epoch "${PULL_DIR}/multipaz-testapp-red.apk" "${PULL_DIR}/multipaz-testapp-red.apk.sigstore.json" "$GIT_SHA" "multipaz-testapp-red.apk")" || {
  err "Provenance verification failed for red APK (commit $GIT_SHA)."
  exit 1
}
CANDIDATE_EPOCH="$META_EPOCH"
if [[ "$BLUE_EPOCH" -lt "$CANDIDATE_EPOCH" ]]; then
  CANDIDATE_EPOCH="$BLUE_EPOCH"
fi
if [[ "$RED_EPOCH" -lt "$CANDIDATE_EPOCH" ]]; then
  CANDIDATE_EPOCH="$RED_EPOCH"
fi
log "Provenance verification succeeded (metaEpoch=${META_EPOCH}, blueEpoch=${BLUE_EPOCH}, redEpoch=${RED_EPOCH})."

if [[ "$OCI_TAG" == "main" && "$FORCE" -ne 1 ]]; then
  CURRENT_TARGET="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"
  if [[ -n "$CURRENT_TARGET" && -f "${CURRENT_TARGET}/metadata.json" ]]; then
    CURRENT_EPOCH=""
    if [[ -f "${CURRENT_TARGET}/.verified-epoch" ]]; then
      CURRENT_EPOCH="$(tr -d '[:space:]' < "${CURRENT_TARGET}/.verified-epoch")"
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

if [[ "$DRY_RUN" -eq 1 ]]; then
  log "Dry run succeeded: version=${APP_VERSION}, gitSha=${GIT_SHA}, digest=${DIGEST}."
  exit 0
fi

RELEASE_NAME="${GIT_SHA}-${DIGEST:7:12}"
RELEASE_DIR="${RELEASES_DIR}/${RELEASE_NAME}"
TMP_RELEASE_DIR="${RELEASES_DIR}/.${RELEASE_NAME}.tmp.$$"

rm -rf "$TMP_RELEASE_DIR"
mkdir -p "$TMP_RELEASE_DIR"
cp "${PULL_DIR}/metadata.json" "${TMP_RELEASE_DIR}/metadata.json"
cp "${PULL_DIR}/LATEST-VERSION.txt" "${TMP_RELEASE_DIR}/LATEST-VERSION.txt"
cp "${PULL_DIR}/multipaz-testapp-blue.apk.sigstore.json" "${TMP_RELEASE_DIR}/multipaz-testapp-blue.apk.sigstore.json"
cp "${PULL_DIR}/multipaz-testapp-red.apk.sigstore.json" "${TMP_RELEASE_DIR}/multipaz-testapp-red.apk.sigstore.json"
cp "${PULL_DIR}/metadata.json.sigstore.json" "${TMP_RELEASE_DIR}/metadata.json.sigstore.json"
printf '%s\n' "$DIGEST" > "${TMP_RELEASE_DIR}/.digest"
printf '%s\n' "$CANDIDATE_EPOCH" > "${TMP_RELEASE_DIR}/.verified-epoch"
chmod 0755 "$TMP_RELEASE_DIR"
chmod 0644 "${TMP_RELEASE_DIR}/metadata.json" \
  "${TMP_RELEASE_DIR}/LATEST-VERSION.txt" \
  "${TMP_RELEASE_DIR}/multipaz-testapp-blue.apk.sigstore.json" \
  "${TMP_RELEASE_DIR}/multipaz-testapp-red.apk.sigstore.json" \
  "${TMP_RELEASE_DIR}/metadata.json.sigstore.json" \
  "${TMP_RELEASE_DIR}/.digest" \
  "${TMP_RELEASE_DIR}/.verified-epoch"

DEST_BLUE_APK="${WEBROOT_DIR}/${BLUE_FILENAME}"
DEST_RED_APK="${WEBROOT_DIR}/${RED_FILENAME}"

STAGE_TMP_BLUE="$(mktemp "${WEBROOT_DIR}/.${BLUE_FILENAME}.tmp.XXXXXX")"
STAGE_TMP_RED="$(mktemp "${WEBROOT_DIR}/.${RED_FILENAME}.tmp.XXXXXX")"
cp "${PULL_DIR}/multipaz-testapp-blue.apk" "$STAGE_TMP_BLUE"
cp "${PULL_DIR}/multipaz-testapp-red.apk" "$STAGE_TMP_RED"
chmod 0644 "$STAGE_TMP_BLUE" "$STAGE_TMP_RED"
apply_ownership "$STAGE_TMP_BLUE"
apply_ownership "$STAGE_TMP_RED"

mv -Tf "$STAGE_TMP_BLUE" "$DEST_BLUE_APK"
STAGE_TMP_BLUE=""
mv -Tf "$STAGE_TMP_RED" "$DEST_RED_APK"
STAGE_TMP_RED=""

# Update LATEST-VERSION.txt only after both APKs are atomically in place.
atomic_write_file "$APP_VERSION" "${WEBROOT_DIR}/LATEST-VERSION.txt" 0644 "$WEB_OWNER" "$WEB_GROUP"

PREV_TARGET="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"
PREV_LINK_TARGET="$(readlink -f "$PREV_LINK" 2>/dev/null || true)"

if [[ -d "$RELEASE_DIR" ]]; then
  if [[ "$RELEASE_DIR" == "$PREV_TARGET" || "$RELEASE_DIR" == "$PREV_LINK_TARGET" ]]; then
    RELEASE_DIR="${RELEASES_DIR}/${RELEASE_NAME}-$(date -u +%Y%m%dT%H%M%SZ)"
  else
    rm -rf "$RELEASE_DIR"
  fi
fi

mv -T "$TMP_RELEASE_DIR" "$RELEASE_DIR"
TMP_RELEASE_DIR=""

if [[ -n "$PREV_TARGET" && -d "$PREV_TARGET" && "$PREV_TARGET" != "$RELEASE_DIR" ]]; then
  atomic_symlink "$PREV_TARGET" "$PREV_LINK"
fi
atomic_symlink "$RELEASE_DIR" "$CURRENT_LINK"
atomic_write_file "$DIGEST" "$CURRENT_DIGEST_FILE" 0600

prune_releases
log "Deployment succeeded: version=${APP_VERSION}, gitSha=${GIT_SHA}, digest=${DIGEST}."
