# OpenZFS pool hygiene, SMART health monitoring, and mountpoint stubs.
# Dependent services (postgresql, samba-smbd, k3s) each declare
# ConditionPathIsMountPoint + RequiresMountsFor on their respective dataset
# mountpoint so a missing ZFS pool never initializes blank state on the boot
# disk while SSH stays available for recovery.
{ site, ... }:
let
  m = site.storage.mounts;
in
{
  services.zfs.autoScrub = {
    enable = true;
    interval = "monthly";
    pools = [ site.storage.poolName ];
  };

  services.zfs.trim.enable = true;

  # Automatic ZFS snapshots. High-churn telemetry datasets (e.g. VictoriaMetrics,
  # Loki, Postgres WAL) should set `com.sun:auto-snapshot=false` on the dataset
  # to prevent silent snapshot space growth.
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

  # Ensure mountpoint stubs exist cleanly (empty directories only).
  systemd.tmpfiles.rules = [
    "d /mnt/${site.storage.poolName} 0755 root root -"
    "d ${m.postgres} 0755 root root -"
    "d ${m.shares} 0755 root root -"
    "d ${m.apps} 0755 root root -"
  ];
}
