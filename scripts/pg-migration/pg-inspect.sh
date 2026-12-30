#!/usr/bin/env bash
# Read-only PostgreSQL 18 cluster inspection.
# Captures version, sizes, roles & memberships (no password hashes), DB settings
# & grants, extensions & versions, tablespaces, encoding/locale, stray objects in
# the default `postgres` database, active writers, and non-default server config.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

usage() {
  cat <<'EOF'
Usage: pg-inspect.sh --url POSTGRES_URL [--out-json PATH]

Options:
  --url URL        Admin PostgreSQL URL (connecting to `postgres` DB)
  --out-json PATH  Optional path to write full JSON inspection report
  -h, --help       Show this help
EOF
}

PG_URL=""
OUT_JSON=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url)
      PG_URL="$2"
      shift 2
      ;;
    --out-json)
      OUT_JSON="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown argument: $1"
      ;;
  esac
done

[[ -n "$PG_URL" ]] || { usage >&2; die "--url is required"; }
require_cmd python3
require_cmd jq

ADMIN_URL="$(pg_url_with_db "$PG_URL" "postgres")"
HOSTPORT="$(pg_url_hostport "$ADMIN_URL")" || die "Invalid PostgreSQL URL"

log "Inspecting PostgreSQL cluster at ${HOSTPORT} (read-only)..."

CLUSTER_JSON="$(psql_json "$ADMIN_URL" "
SELECT json_build_object(
  'captured_at_utc', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
  'current_user', current_user,
  'server_version', current_setting('server_version'),
  'server_version_num', current_setting('server_version_num')::int,
  'major_version', (current_setting('server_version_num')::int / 10000),
  'databases', COALESCE((
    SELECT json_agg(json_build_object(
      'name', d.datname,
      'owner', pg_get_userbyid(d.datdba),
      'encoding', pg_encoding_to_char(d.encoding),
      'collate', d.datcollate,
      'ctype', d.datctype,
      'locale_provider', d.datlocprovider,
      'tablespace', ts.spcname,
      'size_bytes', pg_database_size(d.oid),
      'size_pretty', pg_size_pretty(pg_database_size(d.oid)),
      'acl', COALESCE(array_to_json(d.datacl::text[]), '[]'::json),
      'settings', COALESCE((
        SELECT array_to_json(s.setconfig)
        FROM pg_db_role_setting s
        WHERE s.setdatabase = d.oid AND s.setrole = 0
      ), '[]'::json)
    ) ORDER BY d.datname)
    FROM pg_database d
    JOIN pg_tablespace ts ON ts.oid = d.dattablespace
    WHERE NOT d.datistemplate
  ), '[]'::json),
  'roles', COALESCE((
    SELECT json_agg(json_build_object(
      'name', r.rolname,
      'superuser', r.rolsuper,
      'inherit', r.rolinherit,
      'createrole', r.rolcreaterole,
      'createdb', r.rolcreatedb,
      'canlogin', r.rolcanlogin,
      'replication', r.rolreplication,
      'bypassrls', r.rolbypassrls,
      'connlimit', r.rolconnlimit,
      'member_of', COALESCE((
        SELECT json_agg(g.rolname ORDER BY g.rolname)
        FROM pg_auth_members m
        JOIN pg_roles g ON g.oid = m.roleid
        WHERE m.member = r.oid
      ), '[]'::json),
      'settings', COALESCE((
        SELECT array_to_json(s.setconfig)
        FROM pg_db_role_setting s
        WHERE s.setrole = r.oid AND s.setdatabase = 0
      ), '[]'::json)
    ) ORDER BY r.rolname)
    FROM pg_roles r
    WHERE r.rolname NOT LIKE 'pg_%'
  ), '[]'::json),
  'tablespaces', COALESCE((
    SELECT json_agg(json_build_object(
      'name', spcname,
      'owner', pg_get_userbyid(spcowner),
      'location', pg_tablespace_location(oid)
    ) ORDER BY spcname)
    FROM pg_tablespace
  ), '[]'::json),
  'non_default_settings', COALESCE((
    SELECT json_agg(json_build_object(
      'name', name,
      'setting', setting,
      'unit', unit,
      'source', source
    ) ORDER BY name)
    FROM pg_settings
    WHERE source NOT IN ('default', 'override')
      AND name NOT IN ('config_file', 'hba_file', 'ident_file', 'data_directory')
  ), '[]'::json),
  'hba_rules', COALESCE((
    SELECT json_agg(json_build_object(
      'line_number', line_number,
      'type', type,
      'database', database,
      'user_name', user_name,
      'address', address,
      'netmask', netmask,
      'auth_method', auth_method,
      'options', options
    ) ORDER BY line_number)
    FROM pg_hba_file_rules
  ), '[]'::json),
  'active_sessions', COALESCE((
    SELECT json_agg(json_build_object(
      'pid', pid,
      'datname', datname,
      'usename', usename,
      'application_name', application_name,
      'client_addr', host(client_addr),
      'state', state,
      'backend_type', backend_type
    ) ORDER BY pid)
    FROM pg_stat_activity
    WHERE pid <> pg_backend_pid()
      AND backend_type = 'client backend'
  ), '[]'::json),
  'db_activity', COALESCE((
    SELECT json_agg(json_build_object(
      'datname', datname,
      'numbackends', numbackends,
      'xact_commit', xact_commit,
      'xact_rollback', xact_rollback,
      'tup_inserted', tup_inserted,
      'tup_updated', tup_updated,
      'tup_deleted', tup_deleted
    ) ORDER BY datname)
    FROM pg_stat_database
    WHERE datname IS NOT NULL AND datname NOT LIKE 'template%'
  ), '[]'::json)
);
")"

# Inspect per-database extensions, schemas, and stray objects (including in `postgres`).
PER_DB_JSON="[]"
while IFS= read -r dbname; do
  [[ -n "$dbname" ]] || continue
  DB_URL="$(pg_url_with_db "$PG_URL" "$dbname")"
  DB_DETAIL="$(psql_json "$DB_URL" "
    SELECT json_build_object(
      'database', current_database(),
      'extensions', COALESCE((
        SELECT json_agg(json_build_object(
          'name', e.extname,
          'version', e.extversion,
          'schema', n.nspname
        ) ORDER BY e.extname)
        FROM pg_extension e
        JOIN pg_namespace n ON n.oid = e.extnamespace
        WHERE e.extname <> 'plpgsql'
      ), '[]'::json),
      'user_schemas', COALESCE((
        SELECT json_agg(json_build_object(
          'name', n.nspname,
          'owner', pg_get_userbyid(n.nspowner),
          'acl', COALESCE(array_to_json(n.nspacl::text[]), '[]'::json)
        ) ORDER BY n.nspname)
        FROM pg_namespace n
        WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema'
      ), '[]'::json),
      'user_tables', COALESCE((
        SELECT json_agg(json_build_object(
          'schema', schemaname,
          'table', tablename,
          'owner', tableowner
        ) ORDER BY schemaname, tablename)
        FROM pg_tables
        WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
      ), '[]'::json),
      'user_sequences', COALESCE((
        SELECT json_agg(json_build_object(
          'schema', schemaname,
          'sequence', sequencename,
          'owner', sequenceowner
        ) ORDER BY schemaname, sequencename)
        FROM pg_sequences
        WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
      ), '[]'::json)
    );
  ")"
  PER_DB_JSON="$(jq --argjson item "$DB_DETAIL" '. + [$item]' <<<"$PER_DB_JSON")"
done < <(jq -r '.databases[].name' <<<"$CLUSTER_JSON")

FULL_JSON="$(jq --arg hostport "$HOSTPORT" --argjson details "$PER_DB_JSON" \
  '. + {target_hostport: $hostport, database_details: $details}' <<<"$CLUSTER_JSON")"

if [[ -n "$OUT_JSON" ]]; then
  mkdir -p "$(dirname "$OUT_JSON")"
  printf '%s\n' "$FULL_JSON" >"$OUT_JSON"
  log "Wrote inspection JSON to ${OUT_JSON}"
fi

# Human-readable summary to stdout
jq -r '
  "=== PostgreSQL Cluster Inspection (" + .target_hostport + ") ===",
  "Server Version : " + .server_version + " (major " + (.major_version|tostring) + ")",
  "Connected As   : " + .current_user,
  "",
  "Databases:",
  (.databases[] | "  - " + .name + " | owner=" + .owner + " | " + .encoding + " (" + .collate + "/" + .ctype + ") | size=" + .size_pretty + " | ts=" + .tablespace + " | settings=" + (.settings|tostring)),
  "",
  "Non-system Roles:",
  (.roles[] | "  - " + .name + " | login=" + (.canlogin|tostring) + " | super=" + (.superuser|tostring) + " | member_of=" + (.member_of|tostring)),
  "",
  "Tablespaces:",
  (.tablespaces[] | "  - " + .name + " | owner=" + .owner + " | location=" + (.location // "<default>")),
  "",
  "Extensions & Tables by Database:",
  (.database_details[] | "  - " + .database + ": extensions=" + ((.extensions | map(.name + "@" + .version)) | tostring) + ", tables=" + ((.user_tables | length) | tostring) + ", sequences=" + ((.user_sequences | length) | tostring)),
  "",
  "Active Client Sessions (excluding self): " + ((.active_sessions | length) | tostring),
  (.active_sessions[]? | "  - pid=" + (.pid|tostring) + " db=" + (.datname // "") + " user=" + (.usename // "") + " addr=" + (.client_addr // "local") + " state=" + (.state // ""))
' <<<"$FULL_JSON"

# Highlight stray user objects in default `postgres` database
POSTGRES_STRAY="$(jq -r '.database_details[] | select(.database == "postgres") | (.user_tables | length) + (.user_sequences | length)' <<<"$FULL_JSON")"
if [[ "${POSTGRES_STRAY:-0}" -gt 0 ]]; then
  echo ""
  echo "WARNING: Default 'postgres' database contains ${POSTGRES_STRAY} user tables/sequences! Review before migration."
fi
