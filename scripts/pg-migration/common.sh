#!/usr/bin/env bash
# Shared helpers for PostgreSQL 18 migration scripts.
# Ensures PG 18 client binaries match the TrueNAS PG 18 server major version,
# never logs credentials, and provides portable `age` resolution.

set -euo pipefail

PG_REQUIRED_MAJOR="${PG_REQUIRED_MAJOR:-18}"
PG18_DOCKER_IMAGE="${PG18_DOCKER_IMAGE:-pgvector/pgvector:pg18}"
NIXPKGS_PINNED_REV="f7a2e428f5d71c47a5a938a3c5ad7138bb291093"

die() {
  echo "ERROR: $*" >&2
  exit 1
}

log() {
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" >&2
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

# Print host:port from a postgres:// URL without exposing credentials.
pg_url_hostport() {
  python3 - "$1" <<'PY'
import sys
from urllib.parse import urlparse

u = urlparse(sys.argv[1])
if u.scheme not in ("postgres", "postgresql"):
    sys.exit(2)
host = u.hostname or ""
port = u.port or 5432
if not host:
    sys.exit(3)
print(f"{host}:{port}")
PY
}

# Return a URL with password replaced by *** for safe logging.
pg_url_redacted() {
  python3 - "$1" <<'PY'
import sys
from urllib.parse import urlparse

u = urlparse(sys.argv[1])
user = u.username or ""
host = u.hostname or ""
port = f":{u.port}" if u.port else ""
auth = f"{user}:***@" if user else ""
path = u.path or ""
query = f"?{u.query}" if u.query else ""
print(f"{u.scheme}://{auth}{host}{port}{path}{query}")
PY
}

# Replace the database path in a postgres:// URL while keeping credentials/query intact.
pg_url_with_db() {
  python3 - "$1" "$2" <<'PY'
import sys
from urllib.parse import quote, urlparse, urlunparse

u = urlparse(sys.argv[1])
db = quote(sys.argv[2], safe="")
print(urlunparse((u.scheme, u.netloc, f"/{db}", u.params, u.query, u.fragment)))
PY
}

# Replace user, password, and database in a postgres:// URL (for real-role tests).
pg_url_with_role() {
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import sys
from urllib.parse import quote, urlparse, urlunparse

u = urlparse(sys.argv[1])
user = quote(sys.argv[2], safe="")
pw = quote(sys.argv[3], safe="")
db = quote(sys.argv[4], safe="")
host = u.hostname or ""
port = f":{u.port}" if u.port else ""
netloc = f"{user}:{pw}@{host}{port}" if pw else f"{user}@{host}{port}"
print(urlunparse((u.scheme, netloc, f"/{db}", u.params, u.query, u.fragment)))
PY
}

# Detect whether native PG client tool matches PG_REQUIRED_MAJOR.
native_pg_bin_matches() {
  local bin="$1"
  command -v "$bin" >/dev/null 2>&1 || return 1
  local ver major
  ver="$("$bin" --version 2>/dev/null | awk '{print $3}')"
  major="${ver%%.*}"
  [[ "$major" == "$PG_REQUIRED_MAJOR" ]]
}

# Run a PostgreSQL 18 client binary (`psql`, `pg_dump`, `pg_dumpall`, `pg_restore`).
# Does NOT attach stdin unless PG_USE_STDIN=1, preventing Docker from stealing
# stdin inside `while read` loops.
run_pg_tool() {
  local bin="$1"
  shift
  if native_pg_bin_matches "$bin"; then
    if [[ "${PG_USE_STDIN:-0}" == "1" ]]; then
      "$bin" "$@"
    else
      "$bin" "$@" </dev/null
    fi
    return $?
  fi

  command -v docker >/dev/null 2>&1 || die \
    "Native ${bin} is not PostgreSQL ${PG_REQUIRED_MAJOR} and 'docker' is not available to run ${PG18_DOCKER_IMAGE}."

  local -a docker_args=(
    run --rm --network host
    -e "PGCONNECT_TIMEOUT=${PGCONNECT_TIMEOUT:-15}"
  )
  if [[ "${PG_USE_STDIN:-0}" == "1" ]]; then
    docker_args+=(-i)
    docker "${docker_args[@]}" "$PG18_DOCKER_IMAGE" "$bin" "$@"
  else
    docker "${docker_args[@]}" "$PG18_DOCKER_IMAGE" "$bin" "$@" </dev/null
  fi
}

run_pg_tool_stdin() {
  PG_USE_STDIN=1 run_pg_tool "$@"
}

# Resolve `age` or `age-keygen`, preferring PATH then pinned nixpkgs.
run_age() {
  if command -v age >/dev/null 2>&1; then
    age "$@"
  elif command -v nix >/dev/null 2>&1; then
    nix --extra-experimental-features 'nix-command flakes' \
      run "github:NixOS/nixpkgs/${NIXPKGS_PINNED_REV}#age" -- "$@"
  else
    die "'age' not found in PATH and 'nix' is unavailable. Install age (https://age-encryption.org)."
  fi
}

run_age_keygen() {
  if command -v age-keygen >/dev/null 2>&1; then
    age-keygen "$@"
  elif command -v nix >/dev/null 2>&1; then
    nix --extra-experimental-features 'nix-command flakes' \
      run "github:NixOS/nixpkgs/${NIXPKGS_PINNED_REV}#age" -- -h >/dev/null 2>&1 || true
    nix --extra-experimental-features 'nix-command flakes' \
      shell "github:NixOS/nixpkgs/${NIXPKGS_PINNED_REV}#age" -c age-keygen "$@"
  else
    die "'age-keygen' not found in PATH and 'nix' is unavailable."
  fi
}

# Query a single JSON document via psql (-Atq).
psql_json() {
  local url="$1"
  local sql="$2"
  run_pg_tool psql "$url" -X -v ON_ERROR_STOP=1 -Atq -c "$sql"
}
