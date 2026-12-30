#!/usr/bin/env bash
# Guarded PostgreSQL 18 restore from an encrypted off-host backup bundle.
#
# Safety invariants:
#   - Requires explicit --target-url AND --confirm-target <host:port>.
#   - Refuses to overwrite an occupied cluster (user DBs, stray `postgres`
#     objects, or non-bootstrap user roles).
#   - Verifies outer archive SHA-256 and every internal file SHA-256 BEFORE
#     touching the database.
#   - Refuses major-version mismatch and missing extension packages.
#   - Reviews globals.sql for bootstrap-role collisions and unexpected
#     tablespace paths; never discards ownership or grants (--no-owner /
#     --no-privileges are strictly forbidden).
#   - Stops immediately on any unexpected SQL/restore error.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

usage() {
  cat <<'EOF'
Usage: pg-restore.sh --archive PATH_OR_S3 --manifest PATH_OR_S3 --age-identity KEYFILE \
                     --target-url URL --confirm-target HOST:PORT [options]

Required:
  --archive PATH|S3          Local path or s3:// URI to pg-backup-*.tar.gz.age
  --manifest PATH|S3         Local path or s3:// URI to pg-backup-*.manifest.json
  --age-identity FILE        age private key file for decrypting the archive
  --target-url URL           Target empty PostgreSQL 18 superuser URL
  --confirm-target HOST:PORT Must exactly match target host:port parsed from --target-url

Optional:
  --jobs N                   Parallel pg_restore worker count (requires native PG 18 pg_restore; recommended 4-8 for 49 GB sulion DB)
  --allow-tablespace-path P  Explicitly allow a custom CREATE TABLESPACE LOCATION path (repeatable)
  --out-checks PATH          Write decrypted expected-checks.json to PATH for pg-verify.sh
  -h, --help                 Show this help
EOF
}

ARCHIVE_SRC=""
MANIFEST_SRC=""
AGE_IDENTITY=""
TARGET_URL=""
CONFIRM_TARGET=""
OUT_CHECKS=""
RESTORE_JOBS=1
declare -a ALLOWED_TABLESPACES=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --archive) ARCHIVE_SRC="$2"; shift 2 ;;
    --manifest) MANIFEST_SRC="$2"; shift 2 ;;
    --age-identity) AGE_IDENTITY="$2"; shift 2 ;;
    --target-url) TARGET_URL="$2"; shift 2 ;;
    --confirm-target) CONFIRM_TARGET="$2"; shift 2 ;;
    --jobs) RESTORE_JOBS="$2"; shift 2 ;;
    --allow-tablespace-path) ALLOWED_TABLESPACES+=("$2"); shift 2 ;;
    --out-checks) OUT_CHECKS="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ -n "$ARCHIVE_SRC" ]] || { usage >&2; die "--archive is required"; }
[[ -n "$MANIFEST_SRC" ]] || { usage >&2; die "--manifest is required"; }
[[ -n "$AGE_IDENTITY" ]] || { usage >&2; die "--age-identity is required"; }
[[ -n "$TARGET_URL" ]] || { usage >&2; die "--target-url is required"; }
[[ -n "$CONFIRM_TARGET" ]] || { usage >&2; die "--confirm-target is required"; }
[[ -r "$AGE_IDENTITY" ]] || die "Cannot read --age-identity file: ${AGE_IDENTITY}"

require_cmd python3
require_cmd jq
require_cmd sha256sum
require_cmd tar

umask 077

ADMIN_URL="$(pg_url_with_db "$TARGET_URL" "postgres")"
TARGET_HOSTPORT="$(pg_url_hostport "$ADMIN_URL")" || die "Invalid --target-url"
[[ "$TARGET_HOSTPORT" == "$CONFIRM_TARGET" ]] || die \
  "Refusing restore: --confirm-target '${CONFIRM_TARGET}' does not match parsed target '${TARGET_HOSTPORT}'."

START_EPOCH="$(date +%s)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pg-restore-XXXXXX")"
chmod 0700 "$WORK_DIR"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

ARCHIVE_LOCAL="${WORK_DIR}/archive.tar.gz.age"
MANIFEST_LOCAL="${WORK_DIR}/outer-manifest.json"

fetch_input() {
  local src="$1"
  local dst="$2"
  if [[ "$src" == s3://* ]]; then
    require_cmd aws
    log "Downloading ${src}..."
    aws s3 cp "$src" "$dst"
  else
    [[ -r "$src" ]] || die "Cannot read input file: ${src}"
    cp "$src" "$dst"
  fi
}

fetch_input "$MANIFEST_SRC" "$MANIFEST_LOCAL"
fetch_input "$ARCHIVE_SRC" "$ARCHIVE_LOCAL"

EXPECTED_ARCHIVE_SHA="$(jq -r '.archive_sha256' "$MANIFEST_LOCAL")"
ACTUAL_ARCHIVE_SHA="$(sha256sum "$ARCHIVE_LOCAL" | awk '{print $1}')"
[[ "$ACTUAL_ARCHIVE_SHA" == "$EXPECTED_ARCHIVE_SHA" ]] || die \
  "Encrypted archive checksum mismatch! expected=${EXPECTED_ARCHIVE_SHA} actual=${ACTUAL_ARCHIVE_SHA}"
log "Verified encrypted archive checksum (${ACTUAL_ARCHIVE_SHA})."

log "Decrypting and extracting archive with age..."
BUNDLE_DIR="${WORK_DIR}/bundle"
mkdir -p "$BUNDLE_DIR"
run_age -d -i "$AGE_IDENTITY" "$ARCHIVE_LOCAL" | tar -C "$BUNDLE_DIR" -xf -
rm -f "$ARCHIVE_LOCAL"

INNER_MANIFEST="${BUNDLE_DIR}/manifest.json"
[[ -f "$INNER_MANIFEST" ]] || die "Decrypted archive missing manifest.json"

# Verify every internal checksum BEFORE touching the target database
verify_internal_sha() {
  local rel="$1"
  local expected="$2"
  local full="${BUNDLE_DIR}/${rel}"
  [[ -f "$full" ]] || die "Decrypted bundle missing expected file: ${rel}"
  local actual
  actual="$(sha256sum "$full" | awk '{print $1}')"
  [[ "$actual" == "$expected" ]] || die "Internal checksum mismatch for ${rel}: expected=${expected} actual=${actual}"
}

verify_internal_sha "globals.sql" "$(jq -r '.files.globals.sha256' "$INNER_MANIFEST")"
verify_internal_sha "server-config.json" "$(jq -r '.files.server_config.sha256' "$INNER_MANIFEST")"
verify_internal_sha "expected-checks.json" "$(jq -r '.files.expected_checks.sha256' "$INNER_MANIFEST")"

while IFS=$'\t' read -r rel sha; do
  verify_internal_sha "$rel" "$sha"
done < <(jq -r '.databases[] | [.file, .sha256] | @tsv' "$INNER_MANIFEST")
log "Verified all internal bundle checksums."

if [[ -n "$OUT_CHECKS" ]]; then
  mkdir -p "$(dirname "$OUT_CHECKS")"
  cp "${BUNDLE_DIR}/expected-checks.json" "$OUT_CHECKS"
  log "Copied expected-checks.json to ${OUT_CHECKS}"
fi

# 1. Check target PG version and occupied-cluster guard
log "Validating target cluster ${TARGET_HOSTPORT} is empty and matches major version..."
MANIFEST_MAJOR="$(jq -r '.major_version' "$INNER_MANIFEST")"

TARGET_STATE="$(psql_json "$ADMIN_URL" "
SELECT json_build_object(
  'current_user', current_user,
  'server_version', current_setting('server_version'),
  'major_version', (current_setting('server_version_num')::int / 10000),
  'user_databases', COALESCE((
    SELECT json_agg(datname ORDER BY datname)
    FROM pg_database
    WHERE NOT datistemplate AND datname <> 'postgres'
  ), '[]'::json),
  'postgres_user_objects', (
    (SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema'))
    + (SELECT count(*) FROM pg_views WHERE schemaname NOT IN ('pg_catalog', 'information_schema'))
    + (SELECT count(*) FROM pg_sequences WHERE schemaname NOT IN ('pg_catalog', 'information_schema'))
    + (SELECT count(*) FROM pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname NOT IN ('information_schema', 'public'))
  ),
  'non_bootstrap_roles', COALESCE((
    SELECT json_agg(rolname ORDER BY rolname)
    FROM pg_roles
    WHERE rolname NOT LIKE 'pg_%'
      AND rolname <> current_user
      AND rolname NOT IN ('rdsadmin')
  ), '[]'::json),
  'available_extensions', COALESCE((
    SELECT json_agg(name ORDER BY name)
    FROM pg_available_extensions
  ), '[]'::json)
);
")"

TARGET_MAJOR="$(jq -r '.major_version' <<<"$TARGET_STATE")"
TARGET_VER="$(jq -r '.server_version' <<<"$TARGET_STATE")"
BOOTSTRAP_USER="$(jq -r '.current_user' <<<"$TARGET_STATE")"

[[ "$TARGET_MAJOR" == "$MANIFEST_MAJOR" ]] || die \
  "Major version mismatch: archive is PG ${MANIFEST_MAJOR}, target ${TARGET_HOSTPORT} is PG ${TARGET_VER} (major ${TARGET_MAJOR})."

USER_DBS_COUNT="$(jq -r '.user_databases | length' <<<"$TARGET_STATE")"
PG_STRAY_COUNT="$(jq -r '.postgres_user_objects' <<<"$TARGET_STATE")"
EXTRA_ROLES_COUNT="$(jq -r '.non_bootstrap_roles | length' <<<"$TARGET_STATE")"

if [[ "$USER_DBS_COUNT" -gt 0 || "$PG_STRAY_COUNT" -gt 0 || "$EXTRA_ROLES_COUNT" -gt 0 ]]; then
  echo "Target cluster ${TARGET_HOSTPORT} is OCCUPIED:" >&2
  echo "  user_databases       : $(jq -c '.user_databases' <<<"$TARGET_STATE")" >&2
  echo "  postgres_user_objects: ${PG_STRAY_COUNT}" >&2
  echo "  non_bootstrap_roles  : $(jq -c '.non_bootstrap_roles' <<<"$TARGET_STATE")" >&2
  die "Refusing to overwrite an occupied PostgreSQL cluster."
fi
log "Target cluster ${TARGET_HOSTPORT} confirmed empty (PG ${TARGET_VER}, bootstrap user '${BOOTSTRAP_USER}')."

# 2. Check all required extensions are available on target BEFORE restoring anything
MISSING_EXTS="$(jq -r --argjson avail "$(jq '.available_extensions' <<<"$TARGET_STATE")" '
  [.required_extensions[].name | select(. as $e | ($avail | index($e)) == null)] | join(", ")
' "$INNER_MANIFEST")"
if [[ -n "$MISSING_EXTS" ]]; then
  die "Target cluster ${TARGET_HOSTPORT} is missing required extension packages: ${MISSING_EXTS}. Install them first!"
fi
log "Verified all required extension packages are available on target."

# 3. Review globals.sql for tablespace paths and bootstrap-role collisions
FILTERED_GLOBALS="${WORK_DIR}/globals.filtered.sql"
ALLOWED_TS_JSON="$(printf '%s\n' "${ALLOWED_TABLESPACES[@]:-}" | jq -R . | jq -s 'map(select(length > 0))')"

python3 - "${BUNDLE_DIR}/globals.sql" "$FILTERED_GLOBALS" "$BOOTSTRAP_USER" "$ALLOWED_TS_JSON" <<'PY'
import json
import re
import sys

src, dst, bootstrap_user, allowed_ts_raw = sys.argv[1:5]
allowed_ts = set(json.loads(allowed_ts_raw))

create_role_re = re.compile(rf"^CREATE ROLE (?:\"{re.escape(bootstrap_user)}\"|{re.escape(bootstrap_user)});\s*$")
alter_role_re = re.compile(rf"^ALTER ROLE (?:\"{re.escape(bootstrap_user)}\"|{re.escape(bootstrap_user)}) WITH .*\bSUPERUSER\b.*;\s*$")
tablespace_re = re.compile(r"^CREATE TABLESPACE\s+(\S+).*LOCATION\s+'([^']+)'", re.IGNORECASE)
grant_by_re = re.compile(r"^(GRANT\s+.+?)\s+GRANTED BY\s+(\S+)(;\s*)$")

filtered_notes = []
with open(src, "r", encoding="utf-8") as fin, open(dst, "w", encoding="utf-8") as fout:
    for lineno, line in enumerate(fin, 1):
        ts_match = tablespace_re.match(line.strip())
        if ts_match:
            ts_name, ts_path = ts_match.group(1), ts_match.group(2)
            if ts_path not in allowed_ts:
                sys.stderr.write(
                    f"ERROR: globals.sql:{lineno} defines tablespace {ts_name} at '{ts_path}'. "
                    f"Verify path exists on target and pass --allow-tablespace-path '{ts_path}' to proceed.\n"
                )
                sys.exit(1)

        if create_role_re.match(line) or alter_role_re.match(line):
            redacted = re.sub(r"PASSWORD\s+'[^']*'", "PASSWORD '***REDACTED***'", line.strip(), flags=re.IGNORECASE)
            filtered_notes.append(f"line {lineno}: {redacted}")
            fout.write(f"-- [pg-restore.sh filtered bootstrap collision] {line}")
            continue

        gm = grant_by_re.match(line)
        if gm and gm.group(2).strip('"') != bootstrap_user:
            filtered_notes.append(f"line {lineno}: rewrote GRANTED BY {gm.group(2)} -> {bootstrap_user}")
            fout.write(f"{gm.group(1)} GRANTED BY \"{bootstrap_user}\"{gm.group(3)}")
            continue

        fout.write(line)

if filtered_notes:
    sys.stderr.write("Filtered bootstrap-role collision statements from globals.sql:\n")
    for note in filtered_notes:
        sys.stderr.write(f"  {note}\n")
PY

# 4. Restore global roles and memberships BEFORE dependent databases
log "Restoring global roles and memberships (ON_ERROR_STOP=1)..."
run_pg_tool_stdin psql "$ADMIN_URL" -X -v ON_ERROR_STOP=1 <"$FILTERED_GLOBALS" >/dev/null

# 5. Restore each database preserving ownership, grants, DB settings, and extensions
while IFS=$'\t' read -r dbname dump_rel; do
  DB_START="$(date +%s)"
  log "Restoring database '${dbname}' from ${dump_rel} (jobs=${RESTORE_JOBS})..."
  # Note: Do NOT pass --no-owner or --no-privileges. Ownership & grants must survive intact.
  if [[ "$RESTORE_JOBS" -gt 1 ]] && native_pg_bin_matches pg_restore; then
    # Parallel restore needs a seekable file; create the DB first then restore in parallel.
    if ! pg_restore --dbname="$ADMIN_URL" --create --section=pre-data --exit-on-error "${BUNDLE_DIR}/${dump_rel}" 2>"${WORK_DIR}/restore-${dbname}-pre.log"; then
      tail -n 50 "${WORK_DIR}/restore-${dbname}-pre.log" >&2 || true
      die "pg_restore pre-data failed for '${dbname}'"
    fi
    DB_TARGET_URL="$(pg_url_with_db "$TARGET_URL" "$dbname")"
    if ! pg_restore --dbname="$DB_TARGET_URL" --section=data --section=post-data --jobs="$RESTORE_JOBS" --exit-on-error "${BUNDLE_DIR}/${dump_rel}" 2>"${WORK_DIR}/restore-${dbname}.log"; then
      tail -n 50 "${WORK_DIR}/restore-${dbname}.log" >&2 || true
      die "pg_restore data/post-data failed for '${dbname}'"
    fi
  else
    if [[ "$RESTORE_JOBS" -gt 1 ]]; then
      log "Note: --jobs ${RESTORE_JOBS} requested but native PG ${PG_REQUIRED_MAJOR} pg_restore is not installed; falling back to single-threaded streaming restore."
    fi
    if ! run_pg_tool_stdin pg_restore \
      --dbname="$ADMIN_URL" \
      --create \
      --exit-on-error \
      --verbose \
      <"${BUNDLE_DIR}/${dump_rel}" 2>"${WORK_DIR}/restore-${dbname}.log"; then
      tail -n 50 "${WORK_DIR}/restore-${dbname}.log" >&2 || true
      die "pg_restore failed for '${dbname}'"
    fi
  fi
  DB_END="$(date +%s)"
  log "Restored '${dbname}' cleanly in $((DB_END - DB_START))s."
done < <(jq -r '.databases[] | [.database, .file] | @tsv' "$INNER_MANIFEST")

END_EPOCH="$(date +%s)"
ELAPSED="$((END_EPOCH - START_EPOCH))"
log "Restore completed successfully on ${TARGET_HOSTPORT} in ${ELAPSED}s."
printf 'Restore Target : %s\nElapsed Seconds: %d\n' "$TARGET_HOSTPORT" "$ELAPSED"
