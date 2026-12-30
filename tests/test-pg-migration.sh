#!/usr/bin/env bash
# End-to-end disposable rehearsal of the PostgreSQL 18 export, age encryption,
# occupied-cluster refusal, restore, and real-role verification pipeline.
#
# Uses two isolated `pgvector/pgvector:pg18` containers on loopback ports and
# always removes both containers and temporary files on exit.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PG_SCRIPTS="${REPO_ROOT}/scripts/pg-migration"
# shellcheck source=../scripts/pg-migration/common.sh
source "${PG_SCRIPTS}/common.sh"

require_cmd docker
require_cmd python3
require_cmd jq

RUN_ID="$$-$(date +%s)"
SRC_CONTAINER="ahara-nas-rehearsal-src-${RUN_ID}"
DST_CONTAINER="ahara-nas-rehearsal-dst-${RUN_ID}"
ADMIN_PW="rehearsal-admin-${RUN_ID}"
ROLE_PW="rehearsal-role-${RUN_ID}"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ahara-nas-pg-test-${RUN_ID}-XXXXXX")"
chmod 0700 "$WORK_DIR"

cleanup() {
  docker rm -f "$SRC_CONTAINER" "$DST_CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

pick_free_port() {
  python3 - <<'PY'
import socket
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])
PY
}

SRC_PORT="$(pick_free_port)"
DST_PORT="$(pick_free_port)"

log "Starting disposable PG 18 source (${SRC_PORT}) and empty target (${DST_PORT})..."
docker run -d --name "$SRC_CONTAINER" \
  -p "127.0.0.1:${SRC_PORT}:5432" \
  -e "POSTGRES_PASSWORD=${ADMIN_PW}" \
  -e "POSTGRES_INITDB_ARGS=--encoding=UTF8 --locale=C.UTF-8" \
  "$PG18_DOCKER_IMAGE" >/dev/null

docker run -d --name "$DST_CONTAINER" \
  -p "127.0.0.1:${DST_PORT}:5432" \
  -e "POSTGRES_PASSWORD=${ADMIN_PW}" \
  -e "POSTGRES_INITDB_ARGS=--encoding=UTF8 --locale=C.UTF-8" \
  "$PG18_DOCKER_IMAGE" >/dev/null

SRC_URL="postgres://postgres:${ADMIN_PW}@127.0.0.1:${SRC_PORT}/postgres"
DST_URL="postgres://postgres:${ADMIN_PW}@127.0.0.1:${DST_PORT}/postgres"

wait_pg() {
  local container="$1"
  for _ in $(seq 1 60); do
    if docker exec "$container" pg_isready -U postgres -d postgres >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  die "Timed out waiting for ${container}"
}

wait_pg "$SRC_CONTAINER"
wait_pg "$DST_CONTAINER"
log "Both PG 18 containers are ready."

# Seed source cluster mirroring TrueNAS databases, roles, extensions, settings, and grants
log "Seeding realistic TrueNAS fixture (sulion + pgvector/pg_trgm, sulion_broker, harbor, ahara_engineering_quality)..."
run_pg_tool_stdin psql "$SRC_URL" -X -v ON_ERROR_STOP=1 <<SQL >/dev/null
-- Roles mirroring db-migrate-truenas.tf naming
CREATE ROLE sulion_app_app LOGIN PASSWORD '${ROLE_PW}';
CREATE ROLE sulion_app_reader LOGIN PASSWORD '${ROLE_PW}';
CREATE ROLE sulion_broker_app LOGIN PASSWORD '${ROLE_PW}';
CREATE ROLE harbor_app_app LOGIN PASSWORD '${ROLE_PW}';
CREATE ROLE "ahara-observability_engineering_app" LOGIN PASSWORD '${ROLE_PW}';
CREATE ROLE "ahara-observability_engineering_reader" LOGIN PASSWORD '${ROLE_PW}';
CREATE ROLE ahara_readonly_group NOLOGIN;
GRANT ahara_readonly_group TO sulion_app_reader, "ahara-observability_engineering_reader";

CREATE DATABASE sulion OWNER sulion_app_app;
ALTER DATABASE sulion SET work_mem = '32MB';
GRANT CONNECT ON DATABASE sulion TO sulion_app_reader;

CREATE DATABASE sulion_broker OWNER sulion_broker_app;
CREATE DATABASE harbor OWNER harbor_app_app;

CREATE DATABASE ahara_engineering_quality OWNER "ahara-observability_engineering_app";
GRANT CONNECT ON DATABASE ahara_engineering_quality TO "ahara-observability_engineering_reader";
SQL

# Seed `sulion` with pg_trgm + vector (pgvector)
run_pg_tool_stdin psql "$(pg_url_with_db "$SRC_URL" "sulion")" -X -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
CREATE EXTENSION pg_trgm;
CREATE EXTENSION vector;

SET ROLE sulion_app_app;
CREATE TABLE memory_chunks (
  id BIGSERIAL PRIMARY KEY,
  repo TEXT NOT NULL,
  body TEXT NOT NULL,
  embedding vector(3) NOT NULL
);
CREATE INDEX memory_chunks_body_trgm_idx ON memory_chunks USING gin (body gin_trgm_ops);
INSERT INTO memory_chunks (repo, body, embedding) VALUES
  ('ahara-nas', 'ZFS dataset mount guard before postgres start', '[0.1, 0.2, 0.7]'),
  ('sulion', 'Secret broker master key stays off devbox', '[0.8, 0.1, 0.1]'),
  ('airwave', 'SSDP multicast offloaded to ahara-collector', '[0.2, 0.7, 0.1]');
RESET ROLE;

GRANT USAGE ON SCHEMA public TO sulion_app_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO sulion_app_reader;
SQL

# Seed `sulion_broker`
run_pg_tool_stdin psql "$(pg_url_with_db "$SRC_URL" "sulion_broker")" -X -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
SET ROLE sulion_broker_app;
CREATE TABLE broker_credentials (
  id SERIAL PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  ciphertext BYTEA NOT NULL
);
INSERT INTO broker_credentials (name, ciphertext) VALUES
  ('fixture-only-secret', '\xdeadbeef');
RESET ROLE;
SQL

# Seed `harbor`
run_pg_tool_stdin psql "$(pg_url_with_db "$SRC_URL" "harbor")" -X -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
SET ROLE harbor_app_app;
CREATE TABLE candles (
  id BIGSERIAL PRIMARY KEY,
  instrument TEXT NOT NULL,
  close_price NUMERIC(12, 5) NOT NULL
);
INSERT INTO candles (instrument, close_price) VALUES
  ('EUR_USD', 1.08420),
  ('USD_JPY', 154.21000);
RESET ROLE;
SQL

# Seed `ahara_engineering_quality`
run_pg_tool_stdin psql "$(pg_url_with_db "$SRC_URL" "ahara_engineering_quality")" -X -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
SET ROLE "ahara-observability_engineering_app";
CREATE TABLE ci_reports (
  id BIGSERIAL PRIMARY KEY,
  repo TEXT NOT NULL,
  status TEXT NOT NULL
);
INSERT INTO ci_reports (repo, status) VALUES
  ('ahara-vpn', 'passed'),
  ('ahara-trust', 'passed');
RESET ROLE;

GRANT USAGE ON SCHEMA public TO "ahara-observability_engineering_reader";
GRANT SELECT ON ALL TABLES IN SCHEMA public TO "ahara-observability_engineering_reader";
SQL

# Generate fresh age keypair for this rehearsal
AGE_KEY="${WORK_DIR}/rehearsal.age.key"
run_age_keygen -o "$AGE_KEY" 2>"${WORK_DIR}/age-keygen.err"
AGE_PUB="$(grep '^# public key:' "$AGE_KEY" | awk '{print $4}')"
[[ "$AGE_PUB" == age1* ]] || die "Failed to extract age public key"
log "Generated ephemeral age keypair (${AGE_PUB})."

# 1. Inspect source
log "Step 1: Running pg-inspect.sh on source..."
"${PG_SCRIPTS}/pg-inspect.sh" --url "$SRC_URL" --out-json "${WORK_DIR}/src-inspect.json" >/dev/null
jq -e '.major_version == 18' "${WORK_DIR}/src-inspect.json" >/dev/null

# 2. Export & encrypt from source
log "Step 2: Running pg-export.sh from source..."
EXPORT_DIR="${WORK_DIR}/exports"
"${PG_SCRIPTS}/pg-export.sh" \
  --source-url "$SRC_URL" \
  --out-dir "$EXPORT_DIR" \
  --age-recipient "$AGE_PUB"

ARCHIVE_FILE="$(find "$EXPORT_DIR" -maxdepth 1 -name 'pg-backup-*.tar.gz.age' | head -n 1)"
MANIFEST_FILE="$(find "$EXPORT_DIR" -maxdepth 1 -name 'pg-backup-*.manifest.json' | head -n 1)"
[[ -f "$ARCHIVE_FILE" && -f "$MANIFEST_FILE" ]] || die "Export did not produce archive + manifest"

# 3. Negative tests: confirm-target mismatch, occupied cluster refusal, tampered checksum
log "Step 3a: Verifying --confirm-target mismatch is refused..."
if "${PG_SCRIPTS}/pg-restore.sh" \
  --archive "$ARCHIVE_FILE" \
  --manifest "$MANIFEST_FILE" \
  --age-identity "$AGE_KEY" \
  --target-url "$DST_URL" \
  --confirm-target "127.0.0.1:9999" >/dev/null 2>&1; then
  die "Expected pg-restore.sh to reject mismatched --confirm-target"
fi

log "Step 3b: Verifying occupied cluster refusal against source..."
if "${PG_SCRIPTS}/pg-restore.sh" \
  --archive "$ARCHIVE_FILE" \
  --manifest "$MANIFEST_FILE" \
  --age-identity "$AGE_KEY" \
  --target-url "$SRC_URL" \
  --confirm-target "127.0.0.1:${SRC_PORT}" >/dev/null 2>&1; then
  die "Expected pg-restore.sh to refuse overwriting occupied cluster!"
fi

log "Step 3c: Verifying tampered encrypted archive fails checksum check..."
TAMPERED_FILE="${WORK_DIR}/tampered.tar.gz.age"
cp "$ARCHIVE_FILE" "$TAMPERED_FILE"
printf 'X' >>"$TAMPERED_FILE"
if "${PG_SCRIPTS}/pg-restore.sh" \
  --archive "$TAMPERED_FILE" \
  --manifest "$MANIFEST_FILE" \
  --age-identity "$AGE_KEY" \
  --target-url "$DST_URL" \
  --confirm-target "127.0.0.1:${DST_PORT}" >/dev/null 2>&1; then
  die "Expected pg-restore.sh to reject tampered archive!"
fi

# 4. Positive restore into isolated empty PG 18 cluster
log "Step 4: Restoring encrypted backup into empty PG 18 target..."
EXPECTED_CHECKS="${WORK_DIR}/expected-checks.json"
"${PG_SCRIPTS}/pg-restore.sh" \
  --archive "$ARCHIVE_FILE" \
  --manifest "$MANIFEST_FILE" \
  --age-identity "$AGE_KEY" \
  --target-url "$DST_URL" \
  --confirm-target "127.0.0.1:${DST_PORT}" \
  --out-checks "$EXPECTED_CHECKS"

# 5. Verify structural parity + real application roles (read, rolled-back write, read-only denial)
log "Step 5: Running pg-verify.sh with real application roles..."
ROLE_TESTS="${WORK_DIR}/role-tests.json"
cat >"$ROLE_TESTS" <<EOF
[
  {
    "database": "sulion",
    "role": "sulion_app_app",
    "password": "${ROLE_PW}",
    "mode": "readwrite",
    "read_sql": "SELECT repo FROM memory_chunks ORDER BY embedding <-> '[0.1, 0.2, 0.7]'::vector LIMIT 1;",
    "write_sql": "INSERT INTO memory_chunks (repo, body, embedding) VALUES ('test', 'probe', '[0.3, 0.3, 0.4]');"
  },
  {
    "database": "sulion",
    "role": "sulion_app_reader",
    "password": "${ROLE_PW}",
    "mode": "readonly",
    "read_sql": "SELECT count(*) FROM memory_chunks WHERE body % 'ZFS dataset mount';",
    "denied_write_sql": "INSERT INTO memory_chunks (repo, body, embedding) VALUES ('bad', 'denied', '[0,0,0]');"
  },
  {
    "database": "sulion_broker",
    "role": "sulion_broker_app",
    "password": "${ROLE_PW}",
    "mode": "readwrite",
    "read_sql": "SELECT count(*) FROM broker_credentials;",
    "write_sql": "INSERT INTO broker_credentials (name, ciphertext) VALUES ('probe', E'\\\\x01');"
  },
  {
    "database": "harbor",
    "role": "harbor_app_app",
    "password": "${ROLE_PW}",
    "mode": "readwrite",
    "read_sql": "SELECT count(*) FROM candles;",
    "write_sql": "INSERT INTO candles (instrument, close_price) VALUES ('GBP_USD', 1.27000);"
  },
  {
    "database": "ahara_engineering_quality",
    "role": "ahara-observability_engineering_reader",
    "password": "${ROLE_PW}",
    "mode": "readonly",
    "read_sql": "SELECT count(*) FROM ci_reports;",
    "denied_write_sql": "INSERT INTO ci_reports (repo, status) VALUES ('bad', 'denied');"
  }
]
EOF

"${PG_SCRIPTS}/pg-verify.sh" \
  --target-url "$DST_URL" \
  --expected-checks "$EXPECTED_CHECKS" \
  --role-tests "$ROLE_TESTS"

# 6. Return-export test: verify a fresh backup can be taken from the restored cluster
log "Step 6: Verifying fresh export from restored target (two-way cutover readiness)..."
RETURN_DIR="${WORK_DIR}/return-export"
"${PG_SCRIPTS}/pg-export.sh" \
  --source-url "$DST_URL" \
  --out-dir "$RETURN_DIR" \
  --age-recipient "$AGE_PUB" >/dev/null

echo ""
echo "ALL PG 18 MIGRATION REHEARSAL CHECKS PASSED (disposable fixture)."
