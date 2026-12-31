# Native PostgreSQL 18 with pg_trgm (contrib), pgvector, and PostGIS (unifying
# vellum-and-vector onto the shared PG 18 cluster).
# Data lives strictly on the ZFS postgres dataset; ConditionPathIsMountPoint
# prevents PostgreSQL from ever initializing a blank cluster on the boot disk
# when the pool is unavailable.
{
  site,
  lib,
  pkgs,
  ...
}:
let
  n = site.network;
  k = site.k3s;
  pg = site.postgres;
in
{
  services.postgresql = {
    enable = true;
    package = pkgs.postgresql_18;
    extensions =
      ps: with ps; [
        pgvector
        postgis
      ];
    dataDir = pg.dataDir;
    initdbArgs = [
      "--encoding=UTF8"
      "--locale=en_US.UTF-8"
    ];
    enableTCPIP = true;

    settings = {
      port = pg.port;
      listen_addresses = lib.mkForce "127.0.0.1,${n.address}";
      password_encryption = "scram-sha-256";
      synchronous_commit = "on";
      fsync = "on";
      full_page_writes = "on";
      wal_level = "logical";
      wal_compression = "lz4";
      max_wal_senders = 10;
      max_replication_slots = 10;
      max_worker_processes = 24;
      max_logical_replication_workers = 8;
      max_sync_workers_per_subscription = 2;
      max_slot_wal_keep_size = "20GB";
      checkpoint_timeout = "15min";
      max_wal_size = "8GB";
      shared_buffers = lib.mkDefault "16GB";
      effective_cache_size = lib.mkDefault "48GB";
      maintenance_work_mem = lib.mkDefault "2GB";
      work_mem = lib.mkDefault "64MB";
      max_parallel_workers_per_gather = lib.mkDefault 4;
      max_parallel_maintenance_workers = lib.mkDefault 4;
      log_connections = true;
      log_disconnections = true;
      log_line_prefix = "%m [%p] %q%u@%d/%a ";
      max_connections = 200;
    };

    # Strict scram-sha-256 over TCP, scoped to loopback, K3s pods, devbox, and
    # AWS VPC Lambdas (db-migrate-truenas & ci-ingest). Zero trust or md5 fallback.
    authentication = lib.mkForce ''
      local all postgres peer
      local all ahara    scram-sha-256
      host  all all 127.0.0.1/32        scram-sha-256
      host  all all ${k.clusterCidr}    scram-sha-256
      host  all all ${n.devboxIp}/32    scram-sha-256
      host  all all ${n.awsVpcCidr}     scram-sha-256
    '';
  };

  # Prepare dataDir ONLY when the postgres dataset is actually mounted; NixOS
  # 26.05's postgresql.service mount namespace requires dataDir to exist before
  # ExecStartPre runs, while we must never create it on an unmounted boot disk.
  systemd.services.postgresql-prepare-datadir = {
    description = "Ensure PostgreSQL 18 dataDir exists on the mounted dataset";
    after = [
      "zfs-mount.service"
      "zfs-ensure-datasets.service"
    ];
    before = [ "postgresql.service" ];
    unitConfig = {
      ConditionPathIsMountPoint = site.storage.mounts.postgres;
    };
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${pkgs.coreutils}/bin/install -d -m 0700 -o postgres -g postgres ${pg.dataDir}";
    };
  };

  # Guard postgresql so initdb never runs against an unmounted directory on the
  # boot disk, and order explicitly after ZFS mount + dataset convergence.
  systemd.services.postgresql = {
    after = [
      "zfs-mount.service"
      "zfs-ensure-datasets.service"
      "postgresql-prepare-datadir.service"
    ];
    wants = [ "postgresql-prepare-datadir.service" ];
    unitConfig = {
      ConditionPathIsMountPoint = site.storage.mounts.postgres;
    };
  };
}
