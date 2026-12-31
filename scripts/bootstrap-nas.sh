#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Declaratively erase ONLY the Supermicro boot disk and install ahara-nas.
ZFS data disks are never formatted by this script — import or create ZFS
pools separately after verifying /dev/disk/by-id identifiers.

  scp ~/.ssh/nas-ops.pub root@INSTALLER_IP:/tmp/ops.pub
  ssh root@INSTALLER_IP
  nix run github:chris-arsenault/ahara-nas#bootstrap-nas -- \
    --disk /dev/disk/by-id/BOOT_DISK_ID --key-file /tmp/ops.pub

Required:
  --disk PATH             Stable whole-disk /dev/disk/by-id path for the BOOT disk.
  --key-file PATH         SSH public key(s) authorized for the ops admin user.

Optional:
  --interface IFACE       Override NIC discovery (default: ethernet NIC with link).
  --host-id HEX8          Explicit 8-hex-char ZFS hostId (default: random 8 hex chars).
  --skip-smb-passwords    Skip interactive smbpasswd prompts (configure later via SSH).

Safety:
  --confirm-disk PATH     Non-interactive confirmation; must equal --disk.
  --dry-run               Discover, render, validate, and show the disko plan only.
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

disk=""
key_file=""
interface=""
host_id=""
confirm_disk=""
dry_run=false
skip_smb_passwords=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --disk) disk="$2"; shift 2 ;;
    --key-file) key_file="$2"; shift 2 ;;
    --interface) interface="$2"; shift 2 ;;
    --host-id) host_id="$2"; shift 2 ;;
    --confirm-disk) confirm_disk="$2"; shift 2 ;;
    --dry-run) dry_run=true; shift ;;
    --skip-smb-passwords) skip_smb_passwords=true; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ ${EUID} -eq 0 ]] || die "run this command as root from the NixOS installer"
[[ -n "$disk" ]] || die "--disk is required"
[[ "$disk" == /dev/disk/by-id/* ]] || die "--disk must use a stable /dev/disk/by-id path"
[[ "$disk" != *-part[0-9]* ]] || die "--disk must identify a whole disk, not a partition"
[[ -e "$disk" ]] || die "$disk does not exist"
[[ -n "$key_file" ]] || die "--key-file is required"
[[ -r "$key_file" ]] || die "cannot read $key_file"
[[ "$(uname -m)" == x86_64 ]] || die "ahara-nas is x86_64 only"
[[ -d /sys/firmware/efi/efivars ]] || die "the installer must be booted through UEFI"
grep -q '^ID=nixos' /etc/os-release 2>/dev/null || die "run this from the NixOS installer"
! findmnt -S "$disk" >/dev/null 2>&1 || die "$disk has mounted filesystems; unmount first"

flake="${NAS_BOOTSTRAP_FLAKE:?NAS_BOOTSTRAP_FLAKE is not set}"
export NIX_CONFIG="${NIX_CONFIG:-}
experimental-features = nix-command flakes"

admin_keys=""
while IFS= read -r line; do
  [ -z "$line" ] && continue
  case "$line" in
    ssh-* | sk-ssh-*) admin_keys+="$line"$'\n' ;;
    *) die "not an SSH public key line: $line" ;;
  esac
done <"$key_file"
[ -n "$admin_keys" ] || die "$key_file contains no SSH public keys"

if [ -z "$interface" ]; then
  candidates=()
  for path in /sys/class/net/*; do
    name=$(basename "$path")
    [ "$name" = lo ] && continue
    [ -e "$path/device" ] || continue
    [ "$(cat "$path/type")" = 1 ] || continue
    candidates+=("$name")
  done
  [ ${#candidates[@]} -gt 0 ] || die "no ethernet interface found; pass --interface"
  for name in "${candidates[@]}"; do
    if [ "$(cat "/sys/class/net/$name/carrier" 2>/dev/null || echo 0)" = 1 ]; then
      interface="$name"
      break
    fi
  done
  if [ -z "$interface" ]; then
    [ ${#candidates[@]} -eq 1 ] || die "multiple ethernet ports and none has link; pass --interface"
    interface="${candidates[0]}"
  fi
fi
[ -e "/sys/class/net/$interface" ] || die "no such interface: $interface"
interface_mac=$(cat "/sys/class/net/$interface/address")
echo "using interface $interface ($interface_mac)"

if [ -z "$host_id" ]; then
  host_id=$(openssl rand -hex 4)
fi
[[ "$host_id" =~ ^[0-9a-f]{8}$ ]] || die "--host-id must be 8 lowercase hex characters"
echo "using ZFS hostId $host_id"

workdir=$(mktemp -d /tmp/bootstrap-nas.XXXXXX)
trap 'rm -rf "$workdir"' EXIT

INTERFACE_MAC="$interface_mac" \
HOST_ID="$host_id" \
ADMIN_KEYS="$admin_keys" \
  bash "${NAS_RENDER_MACHINE:?NAS_RENDER_MACHINE is not set}" >"$workdir/machine-values.json"

echo "rendered machine values:"
sed 's/^/  /' "$workdir/machine-values.json"

cp -rT "$flake" "$workdir/repo"
chmod -R u+w "$workdir/repo"
install -m 0644 "$workdir/machine-values.json" "$workdir/repo/hosts/nas/machine-values.json"

echo "validating versioned topology with rendered machine values..."
nix build --dry-run "path:$workdir/repo#nixosConfigurations.nas.config.system.build.toplevel" \
  || die "rendered values failed validation; nothing was touched"

disko="${NAS_DISKO:?NAS_DISKO is not set}"
if [ "$dry_run" = true ]; then
  echo "dry run: skipping disko and install. Only the BOOT disk would be erased with:"
  echo "  $disko --mode destroy,format,mount --flake path:$workdir/repo#nas --argstr disk $disk"
  exit 0
fi

if [ -n "$confirm_disk" ]; then
  [ "$confirm_disk" = "$disk" ] || die "--confirm-disk does not match --disk"
  yes_flag=--yes-wipe-all-disks
else
  echo "about to ERASE BOOT DISK $disk (ZFS data disks untouched). Type: erase $disk"
  read -r answer
  [ "$answer" = "erase $disk" ] || die "confirmation did not match"
  yes_flag=--yes-wipe-all-disks
fi

"$disko" --mode destroy,format,mount $yes_flag \
  --flake "path:$workdir/repo#nas" --argstr disk "$disk"

findmnt /mnt >/dev/null || die "disko did not mount the root filesystem"
findmnt /mnt/boot >/dev/null || die "disko did not mount the ESP"

install -D -m 0644 "$workdir/machine-values.json" /mnt/var/lib/ahara-nas/machine-values.json

nixos-install --no-root-passwd --flake "path:$workdir/repo#nas"

if [ "$skip_smb_passwords" = false ]; then
  echo "Setting interactive Samba passwords (never stored in Nix or Git)..."
  nixos-enter --root /mnt -c 'smbpasswd -a share'
  nixos-enter --root /mnt -c 'smbpasswd -a tsonu'
  nixos-enter --root /mnt -c 'smbpasswd -a sulion'
  nixos-enter --root /mnt -c 'smbpasswd -a media'
fi

cat <<'EOF'

Installed ahara-nas boot disk. Next steps:
  1. Store the matching SSH private key as `nas-ssh-key` in ahara-trust.
  2. Reboot into NixOS and connect via ahara-trust operator terminal (`manage.local.ahara.io`).
  3. Run `sudo nix run github:chris-arsenault/ahara-nas#init-data-pool -- --disks ...` to create the declarative RAID10 `data` pool and all datasets under /mnt/data.
  4. Verify `sudo nas-health-check`, then run `sudo nas-render-agent-kubeconfig` for sulion-enclave.
EOF
