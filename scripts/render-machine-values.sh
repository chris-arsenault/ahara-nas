#!/usr/bin/env bash
set -euo pipefail

: "${INTERFACE_MAC:?INTERFACE_MAC is required}"
: "${HOST_ID:?HOST_ID is required}"
: "${ADMIN_KEYS:?ADMIN_KEYS is required}"

keys_json=""
while IFS= read -r key; do
  [ -z "$key" ] && continue
  escaped=$(printf '%s' "$key" | sed 's/\\/\\\\/g; s/"/\\"/g')
  if [ -n "$keys_json" ]; then
    keys_json="${keys_json},"$'\n'
  fi
  keys_json="${keys_json}    \"${escaped}\""
done <<<"$ADMIN_KEYS"

cat <<EOF
{
  "_comment": "Machine-local hardware and access identity for ahara-nas. Overlaid at build time by bootstrap-nas and nas-update.",
  "interfaceMac": "${INTERFACE_MAC}",
  "hostId": "${HOST_ID}",
  "adminAuthorizedKeys": [
${keys_json}
  ]
}
EOF
