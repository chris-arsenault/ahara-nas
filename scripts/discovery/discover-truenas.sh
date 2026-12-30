#!/usr/bin/env bash
# Compact, read-only, secret-redacting discovery script for TrueNAS (192.168.66.3).
# Designed to fit comfortably in TrueNAS's web-shell buffer (~80-150 lines)
# while capturing every host-only fact missing from Git.
#
# Safety guarantees:
#   - Strictly read-only against disks, ZFS, Docker, SQLite, and PostgreSQL.
#   - Never prints env var values, passwords, TLS keys, or hashes.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: discover-truenas.sh [--pg-url URL] [--out FILE]

Options:
  --pg-url URL   Optional PostgreSQL 18 URL (runs compact pg-inspect summary)
  --out FILE     Also save output to FILE (in addition to printing to stdout)
  -h, --help     Show this help
EOF
}

PG_URL=""
OUT_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pg-url) PG_URL="$2"; shift 2 ;;
    --out) OUT_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"

KNOWN_GIT_STACKS=(
  "ahara-observability"
  "sulion"
  "airwave"
  "legato"
  "house-sensors"
  "harbor"
  "vellum-and-vector"
  "antropy"
  "nas-falkordb"
  "nas-text-embeddings-inference"
)

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

emit_report() {
  echo "=== AHARA-NAS COMPACT DISCOVERY (${TS}) ==="
  printf 'host=%s kernel=%s cpu=%s ram=%s\n' \
    "$(hostname -f 2>/dev/null || hostname)" \
    "$(uname -r)" \
    "$(nproc 2>/dev/null || echo '?')" \
    "$(free -h | awk '/^Mem:/{print $2}')"

  echo ""
  echo "## 1. Physical NICs (MAC + IPv4)"
  ip -o link show | awk -F': ' '$2 !~ /^(lo|docker|br-|veth|cni|flannel|wg|tailscale|virbr)/ {
    iface=$2; sub(/@.*/, "", iface);
    mac="none";
    if (match($0, /link\/ether ([0-9a-f:]+)/, m)) mac=m[1];
    state="DOWN";
    if ($0 ~ /state UP/) state="UP";
    print "  " iface " mac=" mac " state=" state
  }'
  ip -o -4 addr show | awk '$2 !~ /^(lo|docker|br-|veth|cni|flannel)/ {print "  ip " $2 " " $4}'

  echo ""
  echo "## 2. Physical Disks & SMART"
  lsblk -d -o NAME,SIZE,TRAN,ROTA,MODEL,SERIAL 2>/dev/null | sed 's/^/  /' || true
  echo "  by-id (whole disks):"
  if [[ -d /dev/disk/by-id ]]; then
    find /dev/disk/by-id -maxdepth 1 -type l \
      ! -name '*-part*' ! -name 'wwn-*' ! -name 'nvme-eui.*' \
      -printf '  %f -> %l\n' 2>/dev/null | sort | sed 's|\.\./\.\./|/dev/|g'
  fi
  if has_cmd smartctl; then
    echo "  SMART:"
    while IFS= read -r dev; do
      [[ -n "$dev" ]] || continue
      health="$(smartctl -H "/dev/${dev}" 2>/dev/null | awk -F': *' '/overall-health|Health Status/{print $2; exit}')"
      printf '  /dev/%s: %s\n' "$dev" "${health:-unknown (need root?)}"
    done < <(lsblk -dn -o NAME,TYPE | awk '$2=="disk"{print $1}')
  fi

  echo ""
  echo "## 3. ZFS Pools & Top Datasets (excluding ix-apps/system layers)"
  if has_cmd zpool && has_cmd zfs; then
    zpool list -o name,size,alloc,free,health | sed 's/^/  /'
    echo "  vdevs:"
    zpool status -P | awk '/^\s*(pool:|state:|NAME|mirror|raidz|logs|cache|spares|\/dev\/)/ {print "  " $0}'
    echo "  datasets (depth <= 3, excluding .system & ix-apps):"
    zfs list -H -o name,used,avail,mountpoint,acltype,aclinherit,sync,quota \
      | awk -F'\t' '$1 !~ /(\.system|ix-apps|ix-applications)/ && gsub(/\//, "/", $1) <= 2 {
          printf "  %-38s used=%-7s avail=%-7s mnt=%-28s acl=%s/%s sync=%s quota=%s\n", $1,$2,$3,$4,$5,$6,$7,$8
        }'
    echo "  snapshot usage (top 10 non-zero):"
    zfs list -H -o name,usedbysnapshots -s usedbysnapshots \
      | awk -F'\t' '$2 != "0B" && $1 !~ /(\.system|ix-apps|ix-applications)/' \
      | tail -n 10 | sed 's/^/  /'
  else
    echo "  (zpool/zfs not found)"
  fi

  echo ""
  echo "## 4. Share ACL Check (/mnt/*/shares/*)"
  shopt -s nullglob
  local share_found=0
  for share_root in /mnt/*/shares/*; do
    [[ -d "$share_root" ]] || continue
    share_found=1
    printf '  %s (%s)\n' "$share_root" "$(stat -c 'mode=%a uid=%u(%U) gid=%g(%G)' "$share_root" 2>/dev/null || echo '?')"
    if has_cmd nfs4xdr_getfacl; then
      # Print only explicit deny entries or non-owner/group/everyone entries
      nfs4xdr_getfacl "$share_root" 2>/dev/null \
        | grep -E '(^[^#].*:deny|user:|group:)' | head -n 10 | sed 's/^/    /' || true
    elif has_cmd getfacl; then
      getfacl -pc "$share_root" 2>/dev/null | grep -E '^(default:|user:[^:]|group:[^:])' | head -n 10 | sed 's/^/    /' || true
    fi
  done
  shopt -u nullglob
  [[ "$share_found" -eq 1 ]] || echo "  (no /mnt/*/shares/* directories found)"

  echo ""
  echo "## 5. SMB Shares & Local Users (no hashes)"
  if has_cmd midclt && has_cmd jq; then
    midclt call sharing.smb.query 2>/dev/null \
      | jq -r '.[] | "  share=" + .name + " path=" + .path + " enabled=" + (.enabled|tostring) + " ro=" + (.ro|tostring) + " guest=" + (.guestok|tostring) + (if (.auxsmbconf // "") != "" then " aux=<present>" else "" end)' || true
  elif has_cmd testparm; then
    testparm -s 2>/dev/null | grep -E '^\[|^[[:space:]]*(path|read only|valid users|write list|guest ok)[[:space:]]*=' | sed 's/^/  /' || true
  fi
  if has_cmd pdbedit; then
    printf '  smb-users: %s\n' "$(pdbedit -L 2>/dev/null | awk -F: '{print $1 "(" $2 ")"}' | paste -sd, -)"
  fi
  echo "  local-users (uid>=1000):"
  awk -F: '$3 >= 1000 && $3 < 65534 {printf "  %s uid=%s gid=%s home=%s\n", $1, $3, $4, $6}' /etc/passwd

  echo ""
  echo "## 6. Docker Containers, Volumes & TrueNAS Apps"
  if has_cmd docker; then
    local -A found_stacks=()
    local host_only=""
    local pg_containers=""
    while IFS='|' read -r cname cimg cproj cstatus cports; do
      [[ -n "$cname" ]] || continue
      if [[ "${cimg,,}" == *postgres* || "${cimg,,}" == *pgvector* || "${cimg,,}" == *postgis* || "${cname,,}" == *postgres* ]]; then
        pg_containers+="  PG: name=${cname} image=${cimg} status=${cstatus} ports=${cports}"$'\n'
      fi
      local matched=0
      for stack in "${KNOWN_GIT_STACKS[@]}"; do
        if [[ "$cproj" == "$stack" || "$cname" == "$stack"* || "$cname" == *"${stack}"* ]]; then
          found_stacks["$stack"]=1
          matched=1
          break
        fi
      done
      if [[ "$matched" -eq 0 ]]; then
        host_only+="  HOST-ONLY: name=${cname} project=${cproj:-none} image=${cimg} status=${cstatus} ports=${cports}"$'\n'
      fi
    done < <(docker ps -a --format '{{.Names}}|{{.Image}}|{{.Label "com.docker.compose.project"}}|{{.Status}}|{{.Ports}}')

    local present=() missing=()
    for stack in "${KNOWN_GIT_STACKS[@]}"; do
      if [[ -n "${found_stacks[$stack]:-}" ]]; then
        present+=("$stack")
      else
        missing+=("$stack")
      fi
    done
    printf '  git-stacks-present: %s\n' "${present[*]:-none}"
    printf '  git-stacks-missing: %s\n' "${missing[*]:-none}"
    if [[ -n "$pg_containers" ]]; then
      printf '%s' "$pg_containers"
    fi
    if [[ -n "$host_only" ]]; then
      printf '%s' "$host_only"
    else
      echo "  (no host-only containers found)"
    fi

    echo "  named-volumes (excluding 64-hex anonymous):"
    docker volume ls -q 2>/dev/null | grep -Ev '^[0-9a-f]{64}$' | sort | paste -sd' ' - | fold -s -w 96 | sed 's/^/  /' || true
  else
    echo "  (docker not found)"
  fi

  if has_cmd midclt && has_cmd jq; then
    echo "  truenas-apps:"
    midclt call app.query 2>/dev/null \
      | jq -r '.[] | "  app=" + .name + " state=" + (.state // "?") + " ver=" + (.human_version // .version // "?") + " custom=" + ((.custom_app // false)|tostring)' || true
  fi

  echo ""
  echo "## 7. Nginx Proxy Manager Routes (Redacted)"
  if has_cmd docker; then
    local npm_db=""
    while IFS= read -r src; do
      [[ -n "$src" ]] || continue
      if [[ -f "${src}/database.sqlite" ]]; then
        npm_db="${src}/database.sqlite"
        break
      fi
    done < <(docker ps -a --format '{{.Names}} {{.Image}}' \
      | awk 'tolower($0) ~ /nginx-proxy-manager|npm/ {print $1}' \
      | xargs -r docker inspect --format '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' 2>/dev/null || true)

    if [[ -n "$npm_db" ]]; then
      echo "  npm-db: ${npm_db}"
      if has_cmd sqlite3; then
        sqlite3 -readonly -separator ' | ' "$npm_db" \
          "SELECT 'proxy', domain_names, forward_scheme || '://' || forward_host || ':' || forward_port, 'ws=' || allow_websocket_upgrade, 'ssl=' || ssl_forced, 'enabled=' || enabled, CASE WHEN advanced_config != '' THEN 'adv=yes' ELSE 'adv=no' END FROM proxy_host WHERE is_deleted = 0 ORDER BY id;" \
          | sed 's/^/  /' || true
        sqlite3 -readonly -separator ' | ' "$npm_db" \
          "SELECT 'stream', incoming_port, forwarding_host || ':' || forwarding_port, 'tcp=' || tcp_forwarding, 'udp=' || udp_forwarding, 'enabled=' || enabled FROM stream WHERE is_deleted = 0 ORDER BY id;" \
          | sed 's/^/  /' || true
        sqlite3 -readonly -separator ' | ' "$npm_db" \
          "SELECT 'redir', domain_names, forward_http_code || '->' || forward_scheme || '://' || forward_domain_name, 'enabled=' || enabled FROM redirection_host WHERE is_deleted = 0 ORDER BY id;" \
          | sed 's/^/  /' || true
      else
        echo "  (sqlite3 not installed; inspect ${npm_db} read-only)"
      fi
    else
      echo "  (no local NPM database.sqlite detected)"
    fi
  fi

  echo ""
  echo "## 8. Scheduled Tasks (Enabled Only)"
  if has_cmd midclt && has_cmd jq; then
    midclt call cronjob.query 2>/dev/null | jq -r '.[] | select(.enabled) | "  cron: " + (.description // .command) + " user=" + .user' || true
    midclt call pool.scrub.query 2>/dev/null | jq -r '.[] | select(.enabled) | "  scrub: pool=" + .pool_name + " threshold=" + (.threshold|tostring)' || true
    midclt call pool.snapshottask.query 2>/dev/null | jq -r '.[] | select(.enabled) | "  snap: " + .dataset + " rec=" + (.recursive|tostring) + " keep=" + (.lifetime_value|tostring) + .lifetime_unit' || true
    midclt call replication.query 2>/dev/null | jq -r '.[] | select(.enabled) | "  repl: " + .name + " " + (.source_datasets|join(",")) + " -> " + .target_dataset' || true
  fi
  local rcron
  rcron="$(crontab -l 2>/dev/null | grep -Ev '^[[:space:]]*(#|$)' || true)"
  if [[ -n "$rcron" ]]; then
    echo "  root-crontab:"
    printf '%s\n' "$rcron" | sed 's/^/    /'
  fi

  if [[ -n "$PG_URL" ]]; then
    echo ""
    echo "## 9. PostgreSQL 18 Summary"
    local pg_inspect="${SCRIPT_DIR}/../pg-migration/pg-inspect.sh"
    if [[ -x "$pg_inspect" ]]; then
      "$pg_inspect" --url "$PG_URL" | sed 's/^/  /'
    else
      echo "  (pg-inspect.sh not found beside this script)"
    fi
  fi
  echo "=== END DISCOVERY ==="
}

if [[ -n "$OUT_FILE" ]]; then
  mkdir -p "$(dirname "$OUT_FILE")"
  emit_report | tee "$OUT_FILE"
else
  emit_report
fi
