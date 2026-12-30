#!/usr/bin/env bash
# Verifies a restored PostgreSQL 18 cluster against expected-checks.json and
# exercises real application roles (reads, rolled-back writes, and read-only
# write denials).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

usage() {
  cat <<'EOF'
Usage: pg-verify.sh --target-url URL --expected-checks FILE [--role-tests FILE]

Required:
  --target-url URL         Admin PostgreSQL 18 URL of the restored cluster
  --expected-checks FILE   expected-checks.json produced during pg-export.sh / pg-restore.sh

Optional:
  --role-tests FILE        JSON array of real-role checks to execute:
                           [
                             {
                               "database": "sulion",
                               "role": "sulion_app_app",
                               "password": "...",
                               "mode": "readwrite",
                               "read_sql": "SELECT count(*) FROM ...",
                               "write_sql": "INSERT INTO ... VALUES (...)"
                             },
                             {
                               "database": "ahara_engineering_quality",
                               "role": "ahara-observability_engineering_reader",
                               "password": "...",
                               "mode": "readonly",
                               "read_sql": "SELECT count(*) FROM ...",
                               "denied_write_sql": "INSERT INTO ... VALUES (...)"
                             }
                           ]
                           All write_sql statements execute inside BEGIN; ... ROLLBACK; so
                           rehearsal/production data is never mutated.
  -h, --help               Show this help
EOF
}

TARGET_URL=""
EXPECTED_FILE=""
ROLE_TESTS_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-url) TARGET_URL="$2"; shift 2 ;;
    --expected-checks) EXPECTED_FILE="$2"; shift 2 ;;
    --role-tests) ROLE_TESTS_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ -n "$TARGET_URL" ]] || { usage >&2; die "--target-url is required"; }
[[ -n "$EXPECTED_FILE" ]] || { usage >&2; die "--expected-checks is required"; }
[[ -r "$EXPECTED_FILE" ]] || die "Cannot read --expected-checks: ${EXPECTED_FILE}"

require_cmd python3
require_cmd jq

ADMIN_URL="$(pg_url_with_db "$TARGET_URL" "postgres")"
TARGET_HOSTPORT="$(pg_url_hostport "$ADMIN_URL")" || die "Invalid --target-url"

log "Collecting post-restore verification snapshot from ${TARGET_HOSTPORT}..."

ACTUAL_ROLES="$(psql_json "$ADMIN_URL" "
SELECT COALESCE(json_agg(json_build_object(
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
) ORDER BY r.rolname), '[]'::json)
FROM pg_roles r
WHERE r.rolname NOT LIKE 'pg_%';
")"

ACTUAL_DBS="[]"
while IFS= read -r dbname; do
  [[ -n "$dbname" ]] || continue
  DB_URL="$(pg_url_with_db "$TARGET_URL" "$dbname")"
  DB_SNAPSHOT="$(psql_json "$DB_URL" "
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
  ACTUAL_DBS="$(jq --argjson item "$DB_SNAPSHOT" '. + [$item]' <<<"$ACTUAL_DBS")"
done < <(jq -r '.databases[].database' "$EXPECTED_FILE")

ACTUAL_JSON="$(jq -n --argjson roles "$ACTUAL_ROLES" --argjson dbs "$ACTUAL_DBS" '{roles: $roles, databases: $dbs}')"

# Deep comparison in Python for crisp failure diagnostics
python3 - "$EXPECTED_FILE" "$ACTUAL_JSON" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    expected = json.load(f)
actual = json.loads(sys.argv[2])

errors = []

exp_roles = {r["name"]: r for r in expected["roles"]}
act_roles = {r["name"]: r for r in actual["roles"]}

for name, er in sorted(exp_roles.items()):
    ar = act_roles.get(name)
    if not ar:
        errors.append(f"Missing role: {name}")
        continue
    for field in ("superuser", "inherit", "createrole", "createdb", "canlogin", "replication", "bypassrls", "connlimit", "member_of", "settings"):
        if er.get(field) != ar.get(field):
            errors.append(f"Role {name} field '{field}' mismatch: expected={er.get(field)!r} actual={ar.get(field)!r}")

act_dbs = {d["database"]: d for d in actual["databases"]}

for ed in expected["databases"]:
    dbname = ed["database"]
    ad = act_dbs.get(dbname)
    if not ad:
        errors.append(f"Missing database: {dbname}")
        continue

    for field in ("owner", "encoding", "settings"):
        if ed.get(field) != ad.get(field):
            errors.append(f"DB {dbname} field '{field}' mismatch: expected={ed.get(field)!r} actual={ad.get(field)!r}")

    if sorted(ed.get("acl", [])) != sorted(ad.get("acl", [])):
        errors.append(f"DB {dbname} ACL mismatch: expected={ed.get('acl')!r} actual={ad.get('acl')!r}")

    def parse_ver(v):
        parts = []
        for token in str(v).replace("-", ".").split("."):
            parts.append((0, int(token)) if token.isdigit() else (1, token))
        return tuple(parts)

    exp_exts = {e["name"]: e for e in ed.get("extensions", [])}
    act_exts = {e["name"]: e for e in ad.get("extensions", [])}
    if set(exp_exts.keys()) != set(act_exts.keys()):
        errors.append(f"DB {dbname} extensions set mismatch: expected={sorted(exp_exts.keys())} actual={sorted(act_exts.keys())}")
    else:
        for ext_name, ee in sorted(exp_exts.items()):
            ae = act_exts[ext_name]
            if ee.get("schema_name") != ae.get("schema_name"):
                errors.append(f"DB {dbname} extension '{ext_name}' schema mismatch: expected={ee.get('schema_name')!r} actual={ae.get('schema_name')!r}")
            elif ee.get("version") != ae.get("version"):
                if parse_ver(ae.get("version", "")) < parse_ver(ee.get("version", "")):
                    errors.append(f"DB {dbname} extension '{ext_name}' downgraded: expected={ee.get('version')!r} actual={ae.get('version')!r}")
                else:
                    print(f"NOTICE: DB {dbname} extension '{ext_name}' upgraded on target: {ee.get('version')} -> {ae.get('version')}")

    exp_tbls = {(t["schema_name"], t["table_name"]): t for t in ed.get("tables", [])}
    act_tbls = {(t["schema_name"], t["table_name"]): t for t in ad.get("tables", [])}
    for key, et in sorted(exp_tbls.items()):
        at = act_tbls.get(key)
        if not at:
            errors.append(f"DB {dbname} missing table {key[0]}.{key[1]}")
            continue
        if et["owner"] != at["owner"]:
            errors.append(f"DB {dbname} table {key[0]}.{key[1]} owner mismatch: expected={et['owner']} actual={at['owner']}")
        if et["row_count"] != at["row_count"]:
            errors.append(f"DB {dbname} table {key[0]}.{key[1]} row_count mismatch: expected={et['row_count']} actual={at['row_count']}")

    exp_seqs = {(s["schema_name"], s["sequence_name"]): s for s in ed.get("sequences", [])}
    act_seqs = {(s["schema_name"], s["sequence_name"]): s for s in ad.get("sequences", [])}
    for key, es in sorted(exp_seqs.items()):
        asq = act_seqs.get(key)
        if not asq:
            errors.append(f"DB {dbname} missing sequence {key[0]}.{key[1]}")
            continue
        if es["owner"] != asq["owner"]:
            errors.append(f"DB {dbname} sequence {key[0]}.{key[1]} owner mismatch: expected={es['owner']} actual={asq['owner']}")
        if es["last_value"] != asq["last_value"]:
            errors.append(f"DB {dbname} sequence {key[0]}.{key[1]} last_value mismatch: expected={es['last_value']} actual={asq['last_value']}")

if errors:
    sys.stderr.write("VERIFICATION FAILED:\n")
    for err in errors:
        sys.stderr.write(f"  - {err}\n")
    sys.exit(1)

print(
    f"PASS: Structural verification matched "
    f"({len(exp_roles)} roles, {len(expected['databases'])} databases, "
    f"{sum(len(d.get('tables', [])) for d in expected['databases'])} tables, "
    f"{sum(len(d.get('sequences', [])) for d in expected['databases'])} sequences)."
)
PY

# Real-role read/write/denial checks
if [[ -n "$ROLE_TESTS_FILE" ]]; then
  [[ -r "$ROLE_TESTS_FILE" ]] || die "Cannot read --role-tests: ${ROLE_TESTS_FILE}"
  TEST_COUNT="$(jq 'length' "$ROLE_TESTS_FILE")"
  log "Executing ${TEST_COUNT} real-role connection & privilege check(s)..."

  for i in $(seq 0 $((TEST_COUNT - 1))); do
    R_DB="$(jq -r ".[$i].database" "$ROLE_TESTS_FILE")"
    R_ROLE="$(jq -r ".[$i].role" "$ROLE_TESTS_FILE")"
    R_PASS="$(jq -r ".[$i].password // \"\"" "$ROLE_TESTS_FILE")"
    R_MODE="$(jq -r ".[$i].mode" "$ROLE_TESTS_FILE")"
    R_READ="$(jq -r ".[$i].read_sql" "$ROLE_TESTS_FILE")"
    R_WRITE="$(jq -r ".[$i].write_sql // \"\"" "$ROLE_TESTS_FILE")"
    R_DENIED="$(jq -r ".[$i].denied_write_sql // \"\"" "$ROLE_TESTS_FILE")"

    ROLE_URL="$(pg_url_with_role "$TARGET_URL" "$R_ROLE" "$R_PASS" "$R_DB")"

    # 1. Read test
    READ_OUT="$(run_pg_tool psql "$ROLE_URL" -X -v ON_ERROR_STOP=1 -Atq -c "$R_READ")"
    log "  [PASS] ${R_ROLE}@${R_DB} READ succeeded (result=${READ_OUT})"

    # 2. Write test (always wrapped in BEGIN; ... ROLLBACK; so no data is mutated)
    if [[ "$R_MODE" == "readwrite" && -n "$R_WRITE" ]]; then
      run_pg_tool psql "$ROLE_URL" -X -v ON_ERROR_STOP=1 -Atq -c "BEGIN; ${R_WRITE}; ROLLBACK;" >/dev/null
      log "  [PASS] ${R_ROLE}@${R_DB} rolled-back WRITE succeeded"
    fi

    # 3. Denied-write test for read-only roles
    if [[ "$R_MODE" == "readonly" && -n "$R_DENIED" ]]; then
      set +e
      ERR_OUT="$(run_pg_tool psql "$ROLE_URL" -X -v ON_ERROR_STOP=1 -Atq -c "BEGIN; ${R_DENIED}; ROLLBACK;" 2>&1)"
      RC=$?
      set -e
      if [[ "$RC" -eq 0 ]]; then
        die "Read-only role ${R_ROLE}@${R_DB} was unexpectedly allowed to write!"
      fi
      if [[ "$ERR_OUT" != *"permission denied"* ]]; then
        die "Expected 'permission denied' for ${R_ROLE}@${R_DB}, got: ${ERR_OUT}"
      fi
      log "  [PASS] ${R_ROLE}@${R_DB} WRITE properly denied (permission denied)"
    fi
  done
  echo "PASS: All ${TEST_COUNT} real-role privilege checks succeeded."
fi
