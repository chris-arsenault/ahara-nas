# Declarative OpenZFS pool hygiene, dataset layout/tuning, and SMART health
# monitoring.
#
# Safety invariants:
#   - No systemd.tmpfiles.rules stubs under /mnt/data: ZFS owns its own
#     mountpoints, so tmpfiles never collides with zpool/zfs-mount or resets
#     dataset ownership/modes on NixOS activations.
#   - zfs-ensure-datasets.service runs ONLY when the ZFS pool is actually
#     imported (`zpool list -H -o name <pool>`). If the pool is absent or
#     unimported, it exits cleanly without touching the boot disk, and
#     ConditionPathIsMountPoint on postgresql, samba-smbd, and k3s evaluates
#     to false (even when mountpoint directories do not exist).
#   - Every `zfs set` checks the current property value first so re-runs on a
#     live system never trigger unnecessary remounts or busy errors.
{
  site,
  lib,
  pkgs,
  ...
}:
let
  st = site.storage;
  pool = st.poolName;

  setPropCmd =
    dataset: key: val:
    ''set_prop ${lib.escapeShellArg dataset} ${lib.escapeShellArg key} ${lib.escapeShellArg (toString val)}'';

  rootPropCmds = lib.concatStringsSep "\n" (
    lib.mapAttrsToList (k: v: setPropCmd pool k v) st.rootProperties
  );

  datasetCmd =
    ds:
    let
      props = (ds.properties or { }) // {
        mountpoint = ds.mountpoint;
      };
      propLines = lib.concatStringsSep "\n" (
        lib.mapAttrsToList (k: v: setPropCmd ds.name k v) props
      );
      ownerLines = lib.optionalString (ds ? owner && ds ? group) ''
        chown ${lib.escapeShellArg "${ds.owner}:${ds.group}"} ${lib.escapeShellArg ds.mountpoint}
      '';
      modeLines = lib.optionalString (ds ? mode) ''
        chmod ${lib.escapeShellArg ds.mode} ${lib.escapeShellArg ds.mountpoint}
      '';
      aclLines = lib.optionalString (ds ? defaultAcl) ''
        setfacl -d -m ${lib.escapeShellArg ds.defaultAcl} ${lib.escapeShellArg ds.mountpoint}
      '';
    in
    ''
      if ! zfs list -H -o name ${lib.escapeShellArg ds.name} >/dev/null 2>&1; then
        echo "Creating declarative ZFS dataset ${ds.name} -> ${ds.mountpoint}"
        zfs create -p ${lib.escapeShellArg ds.name}
      fi
      ${propLines}
      if [ "$(zfs get -H -o value mounted ${lib.escapeShellArg ds.name})" != "yes" ]; then
        zfs mount ${lib.escapeShellArg ds.name}
      fi
      mountpoint -q ${lib.escapeShellArg ds.mountpoint}
      ${ownerLines}${modeLines}${aclLines}
    '';

  ensureDatasets = pkgs.writeShellApplication {
    name = "nas-ensure-datasets";
    runtimeInputs = with pkgs; [
      acl
      coreutils
      util-linux
      zfs
    ];
    text = ''
      set -euo pipefail

      if ! zpool list -H -o name ${lib.escapeShellArg pool} >/dev/null 2>&1; then
        echo "ZFS pool '${pool}' is not imported; leaving boot disk untouched."
        exit 0
      fi

      set_prop() {
        local ds="$1" key="$2" val="$3"
        local cur
        cur="$(zfs get -H -o value "$key" "$ds")"
        if [ "$cur" != "$val" ]; then
          zfs set "''${key}=''${val}" "$ds"
        fi
      }

      ${rootPropCmds}
      ${lib.concatMapStringsSep "\n" datasetCmd st.datasets}
      echo "Declarative ZFS dataset layout for pool '${pool}' verified."
    '';
  };
in
{
  environment.systemPackages = [ ensureDatasets ];

  # Cap ZFS ARC at 32 GiB on the 125 GiB Supermicro (leaves ~93 GiB for PG 18
  # shared_buffers + K3s workloads). Overridable via lib.mkDefault for test VMs.
  boot.kernelParams = lib.mkDefault [ "zfs.zfs_arc_max=34359738368" ];

  services.zfs.autoScrub = {
    enable = true;
    interval = "monthly";
    pools = [ pool ];
  };

  services.zfs.trim.enable = true;

  # Automatic ZFS snapshots. High-churn datasets (data/postgres,
  # data/observability, data/shares/scratch, data/k3s) declaratively set
  # com.sun:auto-snapshot=false in topology.json.
  services.zfs.autoSnapshot = {
    enable = true;
    flags = "-k -p --utc";
    frequent = 4;
    hourly = 24;
    daily = 7;
    weekly = 4;
    monthly = 6;
  };

  services.smartd = {
    enable = true;
    autodetect = true;
    notifications.systembus-notify.enable = false;
  };

  systemd.services.zfs-ensure-datasets = {
    description = "Ensure declarative OpenZFS datasets, tuning properties, and share permissions";
    wantedBy = [ "multi-user.target" ];
    after = [
      "zfs-import-${pool}.service"
      "zfs-mount.service"
    ];
    before = [
      "postgresql-prepare-datadir.service"
      "postgresql.service"
      "samba-smbd.service"
      "influxdb2.service"
      "victoriametrics.service"
      "loki.service"
      "tempo.service"
      "alloy.service"
      "observability-ingest-gateway.service"
      "k3s.service"
    ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${ensureDatasets}/bin/nas-ensure-datasets";
    };
  };
}
