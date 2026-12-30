#!/usr/bin/env bash
# Repeatable PostgreSQL 18 export & off-host encrypted archival.
#
# Exports:
#   - globals.sql via `pg_dumpall --globals-only` (roles, memberships, tablespaces)
#   - per-database `<db>.dump` via `pg_dump -Fc --create` (settings, owners, grants)
#   - server-config.json (non-default GUCs & pg_hba_file_rules)
#   - expected-checks.json (exact row counts, sequence values, grants, extensions)
#   - manifest.json (metadata + SHA-256 of every internal file)
#
# Bundles everything into an `age`-encrypted tarball (with an unencrypted outer
# archive-manifest.json containing zero secrets) and optionally uploads + verifies
# in S3.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

usage() {
  cat <<'EOF'
Usage: pg-export.sh --source-url URL --out-dir DIR (--age-recipient PUBKEY | --age-recipients-file FILE) [options]

Required:
  --source-url URL            Admin PostgreSQL 18 URL (super-user)
  --out-dir DIR               Directory to write encrypted archive & outer manifest
  --age-recipient PUBKEY      age public key (age1...) for encrypting the backup
  --age-recipients-file FILE  Alternative: file with age public key(s)

Optional:
  --databases DB1,DB2         Comma-separated database list (default: all non-template DBs except `postgres`)
  --include-postgres-db       Also dump `postgres` DB (use only if stray app data exists there)
  --s3-uri s3://bucket/prefix Upload encrypted archive & manifest to S3 and verify retrieval checksum
  --s3-sse MODE               S3 SSE mode: AES256 (default) or aws:kms
  --s3-kms-key-id KEY         KMS key ID/ARN when --s3-sse aws:kms
  --allow-active-writers      Allow export even if non-admin client sessions are connected (rehearsal only!)
  -h, --help                  Show this help
EOF
}

SOURCE_URL=""
OUT_DIR=""
AGE_RECIPIENT=""
AGE_RECIPIENTS_FILE=""
DATABASES_CSV=""
INCLUDE_POSTGRES_DB=0
S3_URI=""
S3_SSE="AES256"
S3_KMS_KEY_ID=""
ALLOW_ACTIVE_WRITERS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source-url) SOURCE_URL="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --age-recipient) AGE_RECIPIENT="$2"; shift 2 ;;
    --age-recipients-file) AGE_RECIPIENTS_FILE="$2"; shift 2 ;;
    --databases) DATABASES_CSV="$2"; shift 2 ;;
    --include-postgres-db) INCLUDE_POSTGRES_DB=1; shift ;;
    --s3-uri) S3_URI="$2"; shift 2 ;;
    --s3-sse) S3_SSE="$2"; shift 2 ;;
    --s3-kms-key-id) S3_KMS_KEY_ID="$2"; shift 2 ;;
    --allow-active-writers) ALLOW_ACTIVE_WRITERS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ -n "$SOURCE_URL" ]] || { usage >&2; die "--source-url is required"; }
[[ -n "$OUT_DIR" ]] || { usage >&2; die "--out-dir is required"; }
if [[ -z "$AGE_RECIPIENT" && -z "$AGE_RECIPIENTS_FILE" ]]; then
  usage >&2
  die "Either --age-recipient or --age-recipients-file is required (role dumps are secrets and must be encrypted)"
fi

require_cmd python3
require_cmd jq
require_cmd sha256sum
require_cmd tar

umask 077

TS="$(date -u +%Y%m%dT%H%M%SZ)"
ADMIN_URL="$(pg_url_with_db "$SOURCE_URL" "postgres")"
HOSTPORT="$(pg_url_hostport "$ADMIN_URL")" || die "Invalid --source-url"

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pg-export-${TS}-XXXXXX")"
chmod 0700 "$WORK_DIR"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

log "Inspecting source PostgreSQL cluster at ${HOSTPORT}..."
INSPECT_FILE="${WORK_DIR}/inspect.json"
"${SCRIPT_DIR}/pg-inspect.sh" --url "$ADMIN_URL" --out-json "$INSPECT_FILE" >/dev/null

SERVER_MAJOR="$(jq -r '.major_version' "$INSPECT_FILE")"
SERVER_VERSION="$(jq -r '.server_version' "$INSPECT_FILE")"
[[ "$SERVER_MAJOR" == "$PG_REQUIRED_MAJOR" ]] || die \
  "Expected PostgreSQL major version ${PG_REQUIRED_MAJOR}, found ${SERVER_VERSION} (major ${SERVER_MAJOR}). Set PG_REQUIRED_MAJOR to override."

ACTIVE_COUNT="$(jq -r '.active_sessions | length' "$INSPECT_FILE")"
if [[ "$ACTIVE_COUNT" -gt 0 && "$ALLOW_ACTIVE_WRITERS" -eq 0 ]]; then
  jq -r '.active_sessions[] | "  pid=\(.pid) db=\(.datname) user=\(.usename) addr=\(.client_addr // "local") state=\(.state)"' "$INSPECT_FILE" >&2
  die "Refusing final export while ${ACTIVE_COUNT} active client session(s) exist. Stop writers first or pass --allow-active-writers for rehearsal."
fi

POSTGRES_STRAY="$(jq -r '.database_details[] | select(.database == "postgres") | (.user_tables | length) + (.user_sequences | length)' "$INSPECT_FILE")"
if [[ "${POSTGRES_STRAY:-0}" -gt 0 && "$INCLUDE_POSTGRES_DB" -eq 0 ]]; then
  die "Default 'postgres' database contains ${POSTGRES_STRAY} user objects! Investigate or pass --include-postgres-db."
fi

# Determine databases to dump
declare -a DB_LIST=()
if [[ -n "$DATABASES_CSV" ]]; then
  IFS=',' read -r -a DB_LIST <<<"$DATABASES_CSV"
else
  while IFS= read -r db; do
    [[ -n "$db" ]] || continue
    if [[ "$db" == "postgres" && "$INCLUDE_POSTGRES_DB" -eq 0 ]]; then
      continue
    fi
    DB_LIST+=("$db")
  done < <(jq -r '.databases[].name' "$INSPECT_FILE")
fi
[[ "${#DB_LIST[@]}" -gt 0 ]] || die "No application databases found to export."

BUNDLE_DIR="${WORK_DIR}/bundle"
mkdir -p "${BUNDLE_DIR}/dumps"

log "Exporting global roles, memberships, and tablespaces (sensitive)..."
run_pg_tool pg_dumpall --dbname="$ADMIN_URL" --globals-only >"${BUNDLE_DIR}/globals.sql"

log "Saving server configuration and authentication rules..."
jq '{
  captured_at_utc,
  target_hostport,
  server_version,
  major_version,
  tablespaces,
  non_default_settings,
  hba_rules
}' "$INSPECT_FILE" >"${BUNDLE_DIR}/server-config.json"

# Dump each database in custom format (-Fc --create) and capture verification snapshot
EXPECTED_DBS_JSON="[]"
REQUIRED_EXTS_JSON="[]"
DUMP_META_JSON="[]"

for db in "${DB_LIST[@]}"; do
  log "Dumping database '${db}' (pg_dump -Fc --create)..."
  DB_URL="$(pg_url_with_db "$SOURCE_URL" "$db")"
  DUMP_REL="dumps/${db}.dump"
  DUMP_PATH="${BUNDLE_DIR}/${DUMP_REL}"
  run_pg_tool pg_dump "$DB_URL" --format=custom --create --compress=zstd:3 >"$DUMP_PATH"

  # Capture exact per-table row counts, sequence states, extensions, and grants for verification
  DB_CHECKS="$(psql_json "$DB_URL" "
    WITH tbls AS (
      SELECT
        n.nspname AS schema_name,
        c.relname AS table_name,
        pg_get_userbyid(c.relowner) AS owner,
        (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text::bigint AS row_count
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relkind IN ('r', 'p')
        AND n.nspname NOT IN ('pg_catalog', 'information_schema')
        AND NOT EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid)
    ),
    seqs AS (
      SELECT
        schemaname AS schema_name,
        sequencename AS sequence_name,
        sequenceowner AS owner,
        last_value
      FROM pg_sequences
      WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
    ),
    exts AS (
      SELECT e.extname AS name, e.extversion AS version, n.nspname AS schema_name
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
      WHERE e.extname <> 'plpgsql'
    ),
    db_info AS (
      SELECT
        d.datname AS name,
        pg_get_userbyid(d.datdba) AS owner,
        pg_encoding_to_char(d.encoding) AS encoding,
        d.datcollate AS dat_collate,
        d.datctype AS dat_ctype,
        COALESCE(array_to_json(d.datacl::text[]), '[]'::json) AS acl,
        COALESCE((
          SELECT array_to_json(s.setconfig)
          FROM pg_db_role_setting s
          WHERE s.setdatabase = d.oid AND s.setrole = 0
        ), '[]'::json) AS settings
      FROM pg_database d
      WHERE d.datname = current_database()
    )
    SELECT json_build_object(
      'database', (SELECT name FROM db_info),
      'owner', (SELECT owner FROM db_info),
      'encoding', (SELECT encoding FROM db_info),
      'collate', (SELECT dat_collate FROM db_info),
      'ctype', (SELECT dat_ctype FROM db_info),
      'acl', (SELECT acl FROM db_info),
      'settings', (SELECT settings FROM db_info),
      'extensions', COALESCE((SELECT json_agg(row_to_json(exts) ORDER BY name) FROM exts), '[]'::json),
      'tables', COALESCE((SELECT json_agg(row_to_json(tbls) ORDER BY schema_name, table_name) FROM tbls), '[]'::json),
      'sequences', COALESCE((SELECT json_agg(row_to_json(seqs) ORDER BY schema_name, sequence_name) FROM seqs), '[]'::json)
    );
  ")"

  EXPECTED_DBS_JSON="$(jq --argjson item "$DB_CHECKS" '. + [$item]' <<<"$EXPECTED_DBS_JSON")"
  REQUIRED_EXTS_JSON="$(jq --argjson exts "$(jq '.extensions' <<<"$DB_CHECKS")" \
    '(. + $exts) | unique_by(.name)' <<<"$REQUIRED_EXTS_JSON")"

  DUMP_SHA="$(sha256sum "$DUMP_PATH" | awk '{print $1}')"
  DUMP_BYTES="$(stat -c%s "$DUMP_PATH")"
  DUMP_META_JSON="$(jq \
    --arg name "$db" \
    --arg path "$DUMP_REL" \
    --arg sha "$DUMP_SHA" \
    --argjson bytes "$DUMP_BYTES" \
    '. + [{database: $name, file: $path, sha256: $sha, size_bytes: $bytes}]' <<<"$DUMP_META_JSON")"
done

jq -n \
  --arg captured_at "$TS" \
  --arg source_hostport "$HOSTPORT" \
  --arg server_version "$SERVER_VERSION" \
  --argjson major_version "$SERVER_MAJOR" \
  --argjson roles "$(jq '.roles' "$INSPECT_FILE")" \
  --argjson databases "$EXPECTED_DBS_JSON" \
  '{
    captured_at_utc: $captured_at,
    source_hostport: $source_hostport,
    server_version: $server_version,
    major_version: $major_version,
    roles: $roles,
    databases: $databases
  }' >"${BUNDLE_DIR}/expected-checks.json"

GLOBALS_SHA="$(sha256sum "${BUNDLE_DIR}/globals.sql" | awk '{print $1}')"
CONFIG_SHA="$(sha256sum "${BUNDLE_DIR}/server-config.json" | awk '{print $1}')"
CHECKS_SHA="$(sha256sum "${BUNDLE_DIR}/expected-checks.json" | awk '{print $1}')"

jq -n \
  --arg exported_at "$TS" \
  --arg source_hostport "$HOSTPORT" \
  --arg server_version "$SERVER_VERSION" \
  --argjson major_version "$SERVER_MAJOR" \
  --arg globals_sha "$GLOBALS_SHA" \
  --arg config_sha "$CONFIG_SHA" \
  --arg checks_sha "$CHECKS_SHA" \
  --argjson required_extensions "$REQUIRED_EXTS_JSON" \
  --argjson dumps "$DUMP_META_JSON" \
  '{
    schema_version: 1,
    exported_at_utc: $exported_at,
    source_hostport: $source_hostport,
    server_version: $server_version,
    major_version: $major_version,
    required_extensions: $required_extensions,
    files: {
      globals: {file: "globals.sql", sha256: $globals_sha},
      server_config: {file: "server-config.json", sha256: $config_sha},
      expected_checks: {file: "expected-checks.json", sha256: $checks_sha}
    },
    databases: $dumps
  }' >"${BUNDLE_DIR}/manifest.json"

ARCHIVE_NAME="pg-backup-${TS}.tar.age"
OUTER_MANIFEST_NAME="pg-backup-${TS}.manifest.json"
ARCHIVE_PATH="${OUT_DIR}/${ARCHIVE_NAME}"
OUTER_MANIFEST_PATH="${OUT_DIR}/${OUTER_MANIFEST_NAME}"

log "Bundling and encrypting archive to ${ARCHIVE_PATH} with age (streaming uncompressed tar over zstd dumps)..."
AGE_ARGS=(-e)
if [[ -n "$AGE_RECIPIENT" ]]; then
  AGE_ARGS+=(-r "$AGE_RECIPIENT")
else
  AGE_ARGS+=(-R "$AGE_RECIPIENTS_FILE")
fi
tar -C "$BUNDLE_DIR" -cf - . | run_age "${AGE_ARGS[@]}" -o "$ARCHIVE_PATH"

ARCHIVE_SHA="$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')"
ARCHIVE_BYTES="$(stat -c%s "$ARCHIVE_PATH")"

jq -n \
  --arg exported_at "$TS" \
  --arg source_hostport "$HOSTPORT" \
  --arg server_version "$SERVER_VERSION" \
  --argjson major_version "$SERVER_MAJOR" \
  --arg archive_file "$ARCHIVE_NAME" \
  --arg archive_sha "$ARCHIVE_SHA" \
  --argjson archive_bytes "$ARCHIVE_BYTES" \
  --argjson required_extensions "$REQUIRED_EXTS_JSON" \
  --argjson databases "$(jq '[.databases[].database]' "${BUNDLE_DIR}/manifest.json")" \
  '{
    schema_version: 1,
    exported_at_utc: $exported_at,
    source_hostport: $source_hostport,
    server_version: $server_version,
    major_version: $major_version,
    encryption: "age",
    archive_file: $archive_file,
    archive_sha256: $archive_sha,
    archive_size_bytes: $archive_bytes,
    databases: $databases,
    required_extensions: $required_extensions
  }' >"$OUTER_MANIFEST_PATH"

if [[ -n "$S3_URI" ]]; then
  require_cmd aws
  S3_BASE="${S3_URI%/}"
  S3_ARCHIVE="${S3_BASE}/${ARCHIVE_NAME}"
  S3_MANIFEST="${S3_BASE}/${OUTER_MANIFEST_NAME}"
  SSE_ARGS=(--sse "$S3_SSE")
  if [[ "$S3_SSE" == "aws:kms" && -n "$S3_KMS_KEY_ID" ]]; then
    SSE_ARGS+=(--ssekms-key-id "$S3_KMS_KEY_ID")
  fi

  log "Uploading encrypted archive and outer manifest to ${S3_BASE}..."
  aws s3 cp "$ARCHIVE_PATH" "$S3_ARCHIVE" "${SSE_ARGS[@]}"
  aws s3 cp "$OUTER_MANIFEST_PATH" "$S3_MANIFEST" "${SSE_ARGS[@]}"

  log "Verifying S3 round-trip checksum..."
  VERIFY_DL="${WORK_DIR}/s3-verify.age"
  aws s3 cp "$S3_ARCHIVE" "$VERIFY_DL"
  DL_SHA="$(sha256sum "$VERIFY_DL" | awk '{print $1}')"
  [[ "$DL_SHA" == "$ARCHIVE_SHA" ]] || die "S3 round-trip checksum mismatch: expected ${ARCHIVE_SHA}, got ${DL_SHA}"
  log "S3 upload verified (sha256=${ARCHIVE_SHA})."
fi

log "Export complete."
printf 'Archive  : %s\nManifest : %s\nSHA-256  : %s\n' "$ARCHIVE_PATH" "$OUTER_MANIFEST_PATH" "$ARCHIVE_SHA"
