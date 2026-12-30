#!/usr/bin/env bash
# Renders a root-only 0600 .env from AWS SSM (using the EC2 IAM instance
# profile), rewrites DB hostnames from 192.168.66.3 to this EC2 host's private
# IP (local PG 18), verifies master.key is present and readable by UID 7322,
# and starts the temporary Sulion Control Plane + TEI stack.
#
# Run on the temporary Phase 3 EC2 host ONLY after PG 18 restore & pg-verify.sh
# have passed and TrueNAS Sulion has been stopped (single-writer invariant!).

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: start-sulion-ec2.sh --image-tag 40_CHAR_SHA [--db-host IP] [--region us-east-1] [-- service ...]
EOF
}

IMAGE_TAG=""
DB_HOST=""
REGION="us-east-1"
declare -a SERVICES=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image-tag) IMAGE_TAG="$2"; shift 2 ;;
    --db-host) DB_HOST="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --) shift; SERVICES=("$@"); break ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ "$IMAGE_TAG" =~ ^[0-9a-f]{40}$ ]] || { echo "ERROR: --image-tag must be a 40-char git SHA" >&2; exit 1; }
[[ ${EUID} -eq 0 ]] || { echo "ERROR: run as root on the temporary EC2 host" >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BROKER_KEY="/opt/sulion-migration/broker/master.key"
[[ -s "$BROKER_KEY" ]] || { echo "ERROR: missing ${BROKER_KEY} (decrypt/copy from TrueNAS first)" >&2; exit 1; }

# Broker container runs as UID/GID 7322.
chown 7322:7322 /opt/sulion-migration/broker "$BROKER_KEY"
chmod 0500 /opt/sulion-migration/broker
chmod 0400 "$BROKER_KEY"

# Detect EC2 private IP via IMDSv2 (fallback to primary route IP).
IMDS_TOKEN="$(curl -sf -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60" || true)"
if [[ -n "$IMDS_TOKEN" ]]; then
  EC2_PRIVATE_IP="$(curl -sf -H "X-aws-ec2-metadata-token: ${IMDS_TOKEN}" http://169.254.169.254/latest/meta-data/local-ipv4)"
else
  EC2_PRIVATE_IP="$(ip -4 route get 1.1.1.1 | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')"
fi
[[ -n "$EC2_PRIVATE_IP" ]] || { echo "ERROR: could not determine EC2 private IP" >&2; exit 1; }

ssm_get() {
  aws ssm get-parameter --region "$REGION" --name "$1" --with-decryption --query Parameter.Value --output text
}

DB_TARGET_HOST="${DB_HOST:-$EC2_PRIVATE_IP}"

rewrite_pg_host() {
  python3 - "$1" "$DB_TARGET_HOST" <<'PY'
import sys
from urllib.parse import urlparse, urlunparse
u = urlparse(sys.argv[1])
host = sys.argv[2]
port = f":{u.port}" if u.port else ":5432"
auth = ""
if u.username:
    auth = f"{u.username}:{u.password}@" if u.password is not None else f"{u.username}@"
print(urlunparse((u.scheme, f"{auth}{host}{port}", u.path, u.params, u.query, u.fragment)))
PY
}

umask 077
ENV_FILE="/opt/sulion-migration/.env"

SULION_DB_URL="$(rewrite_pg_host "$(ssm_get /ahara/truenas-db/sulion/app/url)")"
SULION_SECRET_BROKER_DB_URL="$(rewrite_pg_host "$(ssm_get /ahara/truenas-db/sulion/broker/url)")"

cat > "$ENV_FILE" <<EOF
IMAGE_TAG=${IMAGE_TAG}
EC2_PRIVATE_IP=${EC2_PRIVATE_IP}
SULION_DB_URL=${SULION_DB_URL}
SULION_SECRET_BROKER_DB_URL=${SULION_SECRET_BROKER_DB_URL}
SULION_SECRET_BROKER_REGISTRATION_TOKEN=$(ssm_get /ahara/sulion/secret-broker-registration-token)
SULION_RETRIEVAL_TOKEN=$(ssm_get /ahara/sulion/retrieval-token)
SULION_CODE_INTEL_TOKEN=$(ssm_get /ahara/sulion/code-intel-token)
SULION_AUTH_ISSUER_URL=$(ssm_get /ahara/cognito/issuer-url)
SULION_AUTH_CLIENT_ID=$(ssm_get /ahara/cognito/clients/sulion-app)
SULION_PLAN_MCP_OWNER=$(ssm_get /ahara/cognito/owner-subject)
SULION_COGNITO_USER_POOL_ID=$(ssm_get /ahara/cognito/user-pool-id)
SULION_COGNITO_CLIENT_ID=$(ssm_get /ahara/cognito/clients/sulion-app)
SULION_COGNITO_DOMAIN=$(ssm_get /ahara/cognito/domain)
SULION_ARCHIVE_BUCKET=$(ssm_get /ahara/sulion/archive-bucket)
SULION_UPLOAD_BUCKET=$(ssm_get /ahara/sulion/upload-bucket)
EOF
chmod 0600 "$ENV_FILE"

docker compose -f "${SCRIPT_DIR}/compose.yaml" --env-file "$ENV_FILE" pull "${SERVICES[@]}"
docker compose -f "${SCRIPT_DIR}/compose.yaml" --env-file "$ENV_FILE" up -d --wait "${SERVICES[@]}"

echo "Temporary Sulion Control Plane + TEI is UP on ${EC2_PRIVATE_IP} (:30080 UI, :30081 node/broker/retrieval) -> PG ${DB_TARGET_HOST}:5432."
