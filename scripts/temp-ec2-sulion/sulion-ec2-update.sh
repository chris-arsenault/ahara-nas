#!/usr/bin/env bash
# Pull-based updater for the temporary Phase 3 EC2 Sulion control plane.
# Polls sulion's `node-release` branch (same release pointer as sulion-enclave)
# and invokes start-sulion-ec2.sh whenever a new SHA is published, preserving
# the currently configured DB host in /opt/sulion-migration/.env.

set -euo pipefail

ENV_FILE="/opt/sulion-migration/.env"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_URL="https://github.com/chris-arsenault/sulion.git"
BRANCH="node-release"

[[ -r "$ENV_FILE" ]] || exit 0

LATEST="$(git ls-remote --exit-code "$REPO_URL" "refs/heads/${BRANCH}" | awk '{print $1}')"
[[ "$LATEST" =~ ^[0-9a-f]{40}$ ]] || { echo "Unexpected ref for ${BRANCH}: ${LATEST}" >&2; exit 1; }

CURRENT="$(sed -n 's/^IMAGE_TAG=//p' "$ENV_FILE" | head -n 1)"
if [[ "$CURRENT" == "$LATEST" ]]; then
  exit 0
fi

# Preserve the currently active DB host (192.168.66.3 before PG cutover,
# EC2 private IP after PG cutover).
DB_HOST="$(python3 - "$ENV_FILE" <<'PY'
import sys
from urllib.parse import urlparse

with open(sys.argv[1], "r", encoding="utf-8") as f:
    for line in f:
        if line.startswith("SULION_DB_URL="):
            url = line.split("=", 1)[1].strip()
            host = urlparse(url).hostname
            if host:
                print(host)
                raise SystemExit(0)
raise SystemExit(1)
PY
)"

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Updating EC2 Sulion control plane: ${CURRENT:-none} -> ${LATEST} (db=${DB_HOST})"
exec "${SCRIPT_DIR}/start-sulion-ec2.sh" --image-tag "$LATEST" --db-host "$DB_HOST"
