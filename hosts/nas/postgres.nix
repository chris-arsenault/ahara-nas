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

  # Daily retention pruning for ahara_engineering_quality:
  # Keeps ci_run and quality_scan trend rollups indefinitely while pruning
  # heavy per-file/per-function/finding detail rows beyond the latest 5
  # complete scans on main/master and latest 2 scans (<7d) on other branches.
  systemd.services.pg-prune-engineering-quality = {
    description = "Prune old detail rows in ahara_engineering_quality while preserving trend history";
    after = [ "postgresql.service" ];
    requires = [ "postgresql.service" ];
    unitConfig.ConditionPathIsMountPoint = site.storage.mounts.postgres;
    serviceConfig = {
      Type = "oneshot";
      User = "postgres";
      Group = "postgres";
      ExecStart = lib.getExe (
        pkgs.writeShellApplication {
          name = "pg-prune-engineering-quality";
          runtimeInputs = [ pkgs.postgresql_18 ];
          text = ''
            set -euo pipefail
            if ! psql -Atqc "SELECT 1 FROM pg_database WHERE datname = 'ahara_engineering_quality'" | grep -q '^1$'; then
              echo "pg-prune-engineering-quality: database absent; skipping"
              exit 0
            fi
            psql -d ahara_engineering_quality -v ON_ERROR_STOP=1 <<'SQL'
            DROP TABLE IF EXISTS quality_scan_source;
            DROP TABLE IF EXISTS quality_source;
            DO $$
            BEGIN
              IF to_regclass('public.quality_scan') IS NULL THEN
                RETURN;
              END IF;

              CREATE TEMP TABLE _keep_scans ON COMMIT DROP AS
              SELECT scan_id FROM (
                SELECT
                  scan_id,
                  branch,
                  completed_at,
                  ROW_NUMBER() OVER (PARTITION BY repo, branch ORDER BY completed_at DESC) AS rn
                FROM quality_scan
                WHERE status = 'complete'
              ) ranked
              WHERE (branch IN ('main', 'master') AND rn <= 5)
                 OR (branch NOT IN ('main', 'master') AND rn <= 2 AND completed_at >= NOW() - INTERVAL '7 days')
              UNION
              SELECT scan_id FROM quality_scan
              WHERE status <> 'complete' AND started_at >= NOW() - INTERVAL '24 hours';

              CREATE TEMP TABLE _keep_runs ON COMMIT DROP AS
              SELECT run_id FROM (
                SELECT
                  run_id,
                  branch,
                  created_at,
                  ROW_NUMBER() OVER (PARTITION BY repo, branch ORDER BY created_at DESC) AS rn
                FROM ci_run
              ) ranked
              WHERE (branch IN ('main', 'master') AND rn <= 5)
                 OR (branch NOT IN ('main', 'master') AND rn <= 2 AND created_at >= NOW() - INTERVAL '7 days');

              DELETE FROM quality_function_metric WHERE scan_id NOT IN (SELECT scan_id FROM _keep_scans);
              DELETE FROM quality_file_metric     WHERE scan_id NOT IN (SELECT scan_id FROM _keep_scans);
              DELETE FROM quality_finding         WHERE scan_id NOT IN (SELECT scan_id FROM _keep_scans);
              DELETE FROM test_suite              WHERE run_id  NOT IN (SELECT run_id  FROM _keep_runs);
              DELETE FROM coverage_file           WHERE run_id  IN (SELECT run_id FROM ci_run WHERE created_at < NOW() - INTERVAL '7 days');
              DELETE FROM ci_check                WHERE run_id  IN (SELECT run_id FROM ci_run WHERE created_at < NOW() - INTERVAL '7 days');
            END $$;
            VACUUM (ANALYZE) quality_function_metric, quality_file_metric, quality_finding, test_suite, coverage_file, ci_check;
            SQL
            echo "pg-prune-engineering-quality: retention pass complete"
          '';
        }
      );
    };
  };

  systemd.timers.pg-prune-engineering-quality = {
    description = "Daily retention pruning for ahara_engineering_quality";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnCalendar = "*-*-* 04:15:00";
      Persistent = true;
      RandomizedDelaySec = "30m";
    };
  };
}
