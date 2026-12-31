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

  obs = site.observability;

  # Shared helper used by smartd and ZFS Event Daemon (ZED) to push immediate
  # hardware/storage events into local bare-metal Alertmanager (survives K3s
  # outages) while always logging to systemd-journald.
  alertPush = pkgs.writeShellApplication {
    name = "nas-alert-push";
    runtimeInputs = with pkgs; [
      coreutils
      curl
      jq
    ];
    text = ''
      set -euo pipefail
      alertname="''${1:-NasStorageEvent}"
      severity="''${2:-warning}"
      summary="''${3:-Storage subsystem event}"
      description="''${4:-$summary}"
      component="''${5:-storage}"

      payload=$(jq -nc \
        --arg alertname "$alertname" \
        --arg severity "$severity" \
        --arg summary "$summary" \
        --arg description "$description" \
        --arg component "$component" \
        '[{
          labels: {
            alertname: $alertname,
            severity: $severity,
            component: $component,
            host: "nas",
            source: "event-hook"
          },
          annotations: {
            summary: $summary,
            description: $description
          }
        }]')

      curl -sf --max-time 5 \
        -H "Content-Type: application/json" \
        -d "$payload" \
        "http://127.0.0.1:${toString obs.alertmanagerPort}/api/v2/alerts" >/dev/null || true
    '';
  };

  smartdAlertHook = pkgs.writeShellScript "nas-smartd-alert" ''
    set -euo pipefail
    dev="''${SMARTD_DEVICE:-unknown}"
    failtype="''${SMARTD_FAILTYPE:-warning}"
    msg="''${SMARTD_MESSAGE:-SMART event on $dev}"
    full="''${SMARTD_FULLMESSAGE:-$msg}"
    sev="warning"
    case "$failtype" in
      *Health*|*Error*|*Fail*|*SelfTest*) sev="critical" ;;
    esac
    logger -t smartd-alert "[$sev] $dev ($failtype): $msg"
    ${alertPush}/bin/nas-alert-push "SmartdDriveEvent" "$sev" "SMART $failtype on $dev" "$full" "disk"
  '';

  zedAlertHook = pkgs.writeShellScript "nas-zed-alert" ''
    set -euo pipefail
    subject=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -s) subject="''${2:-}"; shift 2 ;;
        *) shift ;;
      esac
    done
    body="$(cat || true)"
    sev="warning"
    case "$subject $body" in
      *degraded*|*faulted*|*unavail*|*checksum*|*io*|*data*|*corrupt*) sev="critical" ;;
    esac
    logger -t zed-alert "[$sev] ''${subject:-ZFS event}"
    ${alertPush}/bin/nas-alert-push "ZfsEventDaemon" "$sev" "''${subject:-ZFS event on ${pool}}" "''${body:-$subject}" "zfs"
  '';

  setPropCmd =
    dataset: key: val:
    "set_prop ${lib.escapeShellArg dataset} ${lib.escapeShellArg key} ${lib.escapeShellArg (toString val)}";

  rootPropCmds = lib.concatStringsSep "\n" (
    lib.mapAttrsToList (k: v: setPropCmd pool k v) st.rootProperties
  );

  datasetCmd =
    ds:
    let
      props = (ds.properties or { }) // {
        mountpoint = ds.mountpoint;
      };
      propLines = lib.concatStringsSep "\n" (lib.mapAttrsToList (k: v: setPropCmd ds.name k v) props);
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
  environment.systemPackages = [
    ensureDatasets
    alertPush
  ];

  # Cap ZFS ARC at 32 GiB on the 125 GiB Supermicro (leaves ~93 GiB for PG 18
  # shared_buffers + K3s workloads). Overridable via lib.mkDefault for test VMs.
  boot.kernelParams = lib.mkDefault [ "zfs.zfs_arc_max=34359738368" ];

  services.zfs.autoScrub = {
    enable = true;
    interval = "monthly";
    pools = [ pool ];
  };

  services.zfs.trim.enable = true;

  # ZFS Event Daemon forwards pool/vdev/scrub/checksum events into local
  # bare-metal Alertmanager (which emails via SES) and journald.
  services.zfs.zed = {
    enableMail = false;
    settings = {
      ZED_EMAIL_ADDR = [ site.aws.alertTo ];
      ZED_EMAIL_PROG = "${zedAlertHook}";
      ZED_EMAIL_OPTS = "-s '@SUBJECT@'";
      ZED_NOTIFY_INTERVAL_SECS = 3600;
      ZED_NOTIFY_VERBOSE = true;
    };
  };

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

  # SMART monitoring with weekly short self-tests (Sundays 02:00) and monthly
  # long self-tests (1st of month 03:00), temperature thresholds (50C warn /
  # 60C crit), and immediate Alertmanager push on any failure.
  services.smartd = {
    enable = true;
    autodetect = true;
    defaults.autodetected = "-a -o on -S on -n standby,q -s (S/../../7/02|L/../01/./03) -W 4,50,60 -m <nomailer> -M exec ${smartdAlertHook}";
    notifications = {
      wall.enable = false;
      systembus-notify.enable = false;
    };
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
      "k3s.service"
    ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${ensureDatasets}/bin/nas-ensure-datasets";
    };
  };
}
