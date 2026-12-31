#!/usr/bin/env bash
# Declaratively create the Supermicro OpenZFS RAID10 data pool (`data`) and all
# datasets/properties defined in hosts/nas/topology.json.
#
# Intentionally separate from bootstrap-nas / disko.nix so OS reinstalls on the
# boot SSD can NEVER accidentally wipe the 4 SAS data disks.
#
# Usage:
#   nix run github:chris-arsenault/ahara-nas#init-data-pool -- \
#     --disks /dev/disk/by-id/D1,/dev/disk/by-id/D2,/dev/disk/by-id/D3,/dev/disk/by-id/D4 \
#     [--dry-run] [--confirm-disks D1,D2,D3,D4] [--force-destroy]

set -euo pipefail

usage() {
  cat <<'EOF'
Declaratively create the OpenZFS RAID10 data pool (2x 2-way mirrors) and
dataset layout from hosts/nas/topology.json.

Required:
  --disks D1,D2,D3,D4      Four whole-disk /dev/disk/by-id paths (mirror 0: D1+D2, mirror 1: D3+D4)

Safety:
  --confirm-disks LIST     Non-interactive confirmation; must equal --disks
  --force-destroy          Destroy an existing imported pool of the same name first
  --dry-run                Validate disks and print the exact zpool/zfs plan without touching disks
  -h, --help               Show this help
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

disks_csv=""
confirm_disks=""
force_destroy=false
dry_run=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --disks) disks_csv="$2"; shift 2 ;;
    --confirm-disks) confirm_disks="$2"; shift 2 ;;
    --force-destroy) force_destroy=true; shift ;;
    --dry-run) dry_run=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ ${EUID} -eq 0 ]] || die "run as root on the Supermicro NixOS host"
[[ -n "$disks_csv" ]] || { usage >&2; die "--disks is required"; }

IFS=',' read -r -a DISKS <<<"$disks_csv"
[[ "${#DISKS[@]}" -eq 4 ]] || die "--disks must specify exactly 4 disks for RAID10 (got ${#DISKS[@]})"

declare -A SEEN=()
for d in "${DISKS[@]}"; do
  [[ "$d" == /dev/disk/by-id/* ]] || die "disk must use a stable /dev/disk/by-id path: $d"
  [[ "$d" != *-part[0-9]* ]] || die "disk must identify a whole disk, not a partition: $d"
  [[ -e "$d" ]] || die "disk does not exist: $d"
  [[ -z "${SEEN[$d]:-}" ]] || die "duplicate disk path: $d"
  SEEN["$d"]=1
  ! findmnt -S "$d" >/dev/null 2>&1 || die "disk has mounted filesystems: $d"
done

TOPOLOGY="${NAS_TOPOLOGY_JSON:?NAS_TOPOLOGY_JSON is not set}"
[[ -r "$TOPOLOGY" ]] || die "cannot read topology JSON: $TOPOLOGY"

POOL="$(jq -r '.storage.poolName' "$TOPOLOGY")"
ASHIFT="$(jq -r '.storage.poolOptions.ashift' "$TOPOLOGY")"
AUTOTRIM="$(jq -r '.storage.poolOptions.autotrim' "$TOPOLOGY")"

declare -a ZPOOL_ARGS=(
  zpool create -f
  -o "ashift=${ASHIFT}"
  -o "autotrim=${AUTOTRIM}"
  -m "/mnt/${POOL}"
)

while IFS=$'\t' read -r k v; do
  [[ -n "$k" ]] || continue
  ZPOOL_ARGS+=(-O "${k}=${v}")
done < <(jq -r '(.storage.rootCreateProperties // {}) + .storage.rootProperties | to_entries[] | [.key, (.value | tostring)] | @tsv' "$TOPOLOGY")

ZPOOL_ARGS+=(
  "$POOL"
  mirror "${DISKS[0]}" "${DISKS[1]}"
  mirror "${DISKS[2]}" "${DISKS[3]}"
)

echo "=== Declarative ZFS RAID10 Plan (from topology.json) ==="
echo "Pool     : ${POOL} (mountpoint /mnt/${POOL})"
echo "Mirror 0 : ${DISKS[0]} + ${DISKS[1]}"
echo "Mirror 1 : ${DISKS[2]} + ${DISKS[3]}"
echo "Command  : ${ZPOOL_ARGS[*]}"
echo "Datasets :"
jq -r '.storage.datasets[] | "  - \(.name) -> \(.mountpoint) (\(.properties | to_entries | map("\(.key)=\(.value)") | join(", ")))"' "$TOPOLOGY"

if [[ "$dry_run" == "true" ]]; then
  echo "dry run: no disks or pools were modified."
  exit 0
fi

if zpool list -H -o name "$POOL" >/dev/null 2>&1; then
  if [[ "$force_destroy" != "true" ]]; then
    die "pool '${POOL}' is already imported! Pass --force-destroy only after verifying off-host backups."
  fi
fi

if [[ -n "$confirm_disks" ]]; then
  [[ "$confirm_disks" == "$disks_csv" ]] || die "--confirm-disks does not match --disks"
else
  printf "ABOUT TO ERASE ALL 4 DATA DISKS AND CREATE POOL '%s'. Type: erase %s\n" "$POOL" "$POOL"
  read -r answer
  [[ "$answer" == "erase ${POOL}" ]] || die "confirmation did not match"
fi

if zpool list -H -o name "$POOL" >/dev/null 2>&1; then
  echo "Destroying existing imported pool '${POOL}'..."
  zpool destroy "$POOL"
fi

wipe_disks() {
  udevadm settle
  for d in "${DISKS[@]}"; do
    for p in "${d}"-part*; do
      [[ -e "$p" ]] || continue
      zpool labelclear -f "$p" 2>/dev/null || true
      wipefs --lock=yes -af "$p"
    done
    zpool labelclear -f "$d" 2>/dev/null || true
    wipefs --lock=yes -af "$d"
    udevadm settle
    partx -d "$d" 2>/dev/null || true
  done
  udevadm settle
}

create_ok=false
for attempt in 1 2 3; do
  wipe_disks
  echo "Creating RAID10 pool '${POOL}' (attempt ${attempt}/3)..."
  if "${ZPOOL_ARGS[@]}"; then
    create_ok=true
    break
  fi
  echo "zpool create failed on attempt ${attempt}; settling udev before retry..." >&2
  udevadm settle
  sleep 2
done
[[ "$create_ok" == "true" ]] || die "failed to create ZFS pool '${POOL}' after 3 attempts"

if command -v nas-ensure-datasets >/dev/null 2>&1; then
  echo "Applying declarative dataset layout via nas-ensure-datasets..."
  nas-ensure-datasets
else
  echo "Creating declarative datasets from topology.json..."
  while IFS= read -r ds_json; do
    ds_name="$(jq -r '.name' <<<"$ds_json")"
    ds_mnt="$(jq -r '.mountpoint' <<<"$ds_json")"
    zfs create -p -o "mountpoint=${ds_mnt}" "$ds_name"
    while IFS=$'\t' read -r k v; do
      [[ -n "$k" ]] || continue
      zfs set "${k}=${v}" "$ds_name"
    done < <(jq -r '.properties | to_entries[] | [.key, (.value | tostring)] | @tsv' <<<"$ds_json")
  done < <(jq -c '.storage.datasets[]' "$TOPOLOGY")
fi

zpool status "$POOL"
zfs list -r -o name,mountpoint,recordsize,compression,acltype,com.sun:auto-snapshot "$POOL"
