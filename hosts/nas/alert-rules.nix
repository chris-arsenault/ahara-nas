# Bare-metal VictoriaMetrics (vmalert) alert rules for ahara-nas and the
# household appliance fleet. Evaluated natively on ahara-nas so critical
# storage, hardware, database, and K3s alerts still fire during K3s/Grafana
# outages. Validated at Nix build time with `vmalert-tool check`.
{ pkgs, site }:
let
  yaml = pkgs.formats.yaml { };
  pool = site.storage.poolName;

  rulesDoc = {
    groups = [
      {
        name = "nas-zfs";
        interval = "30s";
        rules = [
          {
            alert = "ZfsPoolNotOnline";
            expr = ''nas_zfs_pool_health{pool="${pool}"} != 0'';
            "for" = "1m";
            labels = {
              severity = "critical";
              component = "zfs";
              host = "nas";
            };
            annotations = {
              summary = "ZFS pool ${pool} is NOT ONLINE";
              description = "ZFS pool {{ $labels.pool }} reported non-ONLINE health state ({{ $value }}). Inspect zpool status immediately.";
            };
          }
          {
            alert = "ZfsVdevErrors";
            expr = ''sum by (pool, vdev, type) (nas_zfs_vdev_errors{pool="${pool}"}) > 0'';
            "for" = "1m";
            labels = {
              severity = "critical";
              component = "zfs";
              host = "nas";
            };
            annotations = {
              summary = "ZFS vdev {{ $labels.vdev }} has {{ $labels.type }} errors";
              description = "ZFS pool {{ $labels.pool }} vdev {{ $labels.vdev }} reports {{ $value }} {{ $labels.type }} errors.";
            };
          }
          {
            alert = "ZfsPoolCapacityHigh";
            expr = ''(nas_zfs_pool_alloc_bytes{pool="${pool}"} / clamp_min(nas_zfs_pool_size_bytes{pool="${pool}"}, 1)) > 0.80'';
            "for" = "10m";
            labels = {
              severity = "warning";
              component = "zfs";
              host = "nas";
            };
            annotations = {
              summary = "ZFS pool ${pool} above 80% capacity";
              description = "Pool {{ $labels.pool }} is at {{ $value | humanizePercentage }} capacity (ZFS performance degrades above 80%).";
            };
          }
          {
            alert = "ZfsPoolCapacityCritical";
            expr = ''(nas_zfs_pool_alloc_bytes{pool="${pool}"} / clamp_min(nas_zfs_pool_size_bytes{pool="${pool}"}, 1)) > 0.90'';
            "for" = "5m";
            labels = {
              severity = "critical";
              component = "zfs";
              host = "nas";
            };
            annotations = {
              summary = "ZFS pool ${pool} above 90% capacity";
              description = "Pool {{ $labels.pool }} is critically full at {{ $value | humanizePercentage }}.";
            };
          }
          {
            alert = "ZfsScrubOverdue";
            expr = ''nas_zfs_last_scrub_timestamp_seconds{pool="${pool}"} > 0 and (time() - nas_zfs_last_scrub_timestamp_seconds{pool="${pool}"}) > (35 * 86400)'';
            "for" = "1h";
            labels = {
              severity = "warning";
              component = "zfs";
              host = "nas";
            };
            annotations = {
              summary = "ZFS pool ${pool} scrub is overdue (>35 days)";
              description = "Last completed scrub on {{ $labels.pool }} was more than 35 days ago.";
            };
          }
          {
            alert = "ZfsScrubErrorsFound";
            expr = ''nas_zfs_last_scrub_errors{pool="${pool}"} > 0'';
            "for" = "5m";
            labels = {
              severity = "critical";
              component = "zfs";
              host = "nas";
            };
            annotations = {
              summary = "ZFS scrub reported {{ $value }} errors on ${pool}";
              description = "Last scrub on pool {{ $labels.pool }} found {{ $value }} data errors.";
            };
          }
        ];
      }
      {
        name = "nas-disks-smart";
        interval = "60s";
        rules = [
          {
            alert = "SmartDriveHealthFailed";
            expr = "smartctl_device_smart_status == 0";
            "for" = "1m";
            labels = {
              severity = "critical";
              component = "disk";
              host = "nas";
            };
            annotations = {
              summary = "SMART health FAILED on {{ $labels.device }}";
              description = "Drive {{ $labels.device }} ({{ $labels.model_name }}) failed SMART overall health assessment.";
            };
          }
          {
            alert = "SmartMediaErrors";
            expr = ''smartctl_device_attribute{attribute_name=~"Current_Pending_Sector|Offline_Uncorrectable",attribute_value_type="raw"} > 0 or (max_over_time(smartctl_device_attribute{attribute_name="Reallocated_Sector_Ct",attribute_value_type="raw"}[24h]) - min_over_time(smartctl_device_attribute{attribute_name="Reallocated_Sector_Ct",attribute_value_type="raw"}[24h])) > 0'';
            "for" = "5m";
            labels = {
              severity = "critical";
              component = "disk";
              host = "nas";
            };
            annotations = {
              summary = "Active SMART media errors on {{ $labels.device }}";
              description = "Drive {{ $labels.device }} reports pending/uncorrectable sectors or actively increasing reallocated sectors ({{ $labels.attribute_name }}={{ $value }}).";
            };
          }
          {
            alert = "SmartReallocatedSectorsHigh";
            expr = ''smartctl_device_attribute{attribute_name="Reallocated_Sector_Ct",attribute_value_type="raw"} >= 20'';
            "for" = "1h";
            labels = {
              severity = "warning";
              component = "disk";
              host = "nas";
            };
            annotations = {
              summary = "Elevated reallocated sectors on {{ $labels.device }} ({{ $value }})";
              description = "Drive {{ $labels.device }} has accumulated {{ $value }} reallocated sectors. Plan replacement if continuing to grow.";
            };
          }
          {
            alert = "SmartCrcErrorsIncreasing";
            expr = ''(max_over_time(smartctl_device_attribute{attribute_name="UDMA_CRC_Error_Count",attribute_value_type="raw"}[1h]) - min_over_time(smartctl_device_attribute{attribute_name="UDMA_CRC_Error_Count",attribute_value_type="raw"}[1h])) > 0'';
            "for" = "5m";
            labels = {
              severity = "warning";
              component = "disk";
              host = "nas";
            };
            annotations = {
              summary = "SATA UDMA CRC errors increasing on {{ $labels.device }}";
              description = "Check SATA cable/backplane seating for {{ $labels.device }}.";
            };
          }
          {
            alert = "SmartSsdWearHigh";
            expr = "smartctl_device_percentage_used >= 80";
            "for" = "1h";
            labels = {
              severity = "warning";
              component = "disk";
              host = "nas";
            };
            annotations = {
              summary = "SSD wear at {{ $value }}% on {{ $labels.device }}";
              description = "SSD {{ $labels.device }} has used {{ $value }}% of its rated endurance.";
            };
          }
          {
            alert = "SmartDriveTemperatureHigh";
            expr = ''smartctl_device_temperature{temperature_type="current"} >= 55'';
            "for" = "10m";
            labels = {
              severity = "warning";
              component = "disk";
              host = "nas";
            };
            annotations = {
              summary = "Drive {{ $labels.device }} running hot ({{ $value }}C)";
              description = "SMART temperature on {{ $labels.device }} is {{ $value }}C (threshold 55C).";
            };
          }
          {
            alert = "BootFilesystemSpaceHigh";
            expr = ''(1 - (node_filesystem_avail_bytes{job="node-exporter",mountpoint="/"} / clamp_min(node_filesystem_size_bytes{job="node-exporter",mountpoint="/"}, 1))) > 0.80'';
            "for" = "10m";
            labels = {
              severity = "warning";
              component = "disk";
              host = "nas";
            };
            annotations = {
              summary = "NAS boot SSD (/) above 80% full";
              description = "Root filesystem / is {{ $value | humanizePercentage }} full. Consider running nix-collect-garbage.";
            };
          }
          {
            alert = "BootFilesystemSpaceCritical";
            expr = ''(1 - (node_filesystem_avail_bytes{job="node-exporter",mountpoint="/"} / clamp_min(node_filesystem_size_bytes{job="node-exporter",mountpoint="/"}, 1))) > 0.90'';
            "for" = "5m";
            labels = {
              severity = "critical";
              component = "disk";
              host = "nas";
            };
            annotations = {
              summary = "NAS boot SSD (/) critically full (>90%)";
              description = "Root filesystem / is {{ $value | humanizePercentage }} full.";
            };
          }
        ];
      }
      {
        name = "nas-hardware-power";
        interval = "60s";
        rules = [
          {
            alert = "IpmiSensorCritical";
            expr = "ipmi_sensor_state == 2";
            "for" = "2m";
            labels = {
              severity = "critical";
              component = "hardware";
              host = "nas";
            };
            annotations = {
              summary = "IPMI sensor {{ $labels.name }} is CRITICAL";
              description = "Supermicro IPMI sensor {{ $labels.name }} ({{ $labels.type }}) entered CRITICAL state.";
            };
          }
          {
            alert = "EccUncorrectedMemoryError";
            expr = ''increase(node_edac_uncorrectable_errors_total{job="node-exporter"}[15m]) > 0'';
            "for" = "0s";
            labels = {
              severity = "critical";
              component = "hardware";
              host = "nas";
            };
            annotations = {
              summary = "Uncorrected ECC memory error on ahara-nas";
              description = "EDAC reported uncorrected ECC errors on controller {{ $labels.controller }}.";
            };
          }
          {
            alert = "EccCorrectedMemoryErrorSpike";
            expr = ''increase(node_edac_correctable_errors_total{job="node-exporter"}[1h]) > 50'';
            "for" = "5m";
            labels = {
              severity = "warning";
              component = "hardware";
              host = "nas";
            };
            annotations = {
              summary = "Elevated corrected ECC memory errors on ahara-nas";
              description = "EDAC recorded {{ $value }} corrected ECC errors in the last hour on {{ $labels.controller }}. Plan DIMM inspection.";
            };
          }
          {
            alert = "HostPressureStallHigh";
            expr = ''rate(node_pressure_io_waiting_seconds_total{job="node-exporter"}[5m]) > 0.35 or rate(node_pressure_memory_waiting_seconds_total{job="node-exporter"}[5m]) > 0.25'';
            "for" = "10m";
            labels = {
              severity = "warning";
              component = "host";
              host = "nas";
            };
            annotations = {
              summary = "Sustained host I/O or memory PSI stall on ahara-nas";
              description = "Linux PSI waiting ratio exceeded threshold ({{ $value | humanizePercentage }}) for 10m.";
            };
          }
        ];
      }
      {
        name = "nas-services-k3s";
        interval = "30s";
        rules = [
          {
            alert = "PostgresDown";
            expr = ''pg_up == 0 or up{job="postgres-exporter"} == 0'';
            "for" = "1m";
            labels = {
              severity = "critical";
              component = "postgres";
              host = "nas";
            };
            annotations = {
              summary = "PostgreSQL 18 on ahara-nas is DOWN";
              description = "postgres_exporter cannot reach local PostgreSQL 18 on 127.0.0.1:5432.";
            };
          }
          {
            alert = "PostgresConnectionsHigh";
            expr = "(sum(pg_stat_activity_count) / clamp_min(pg_settings_max_connections, 1)) > 0.80";
            "for" = "5m";
            labels = {
              severity = "warning";
              component = "postgres";
              host = "nas";
            };
            annotations = {
              summary = "PostgreSQL 18 connections above 80% of max";
              description = "Active PostgreSQL connections are at {{ $value | humanizePercentage }} of max_connections.";
            };
          }
          {
            alert = "SystemdCriticalUnitFailed";
            expr = ''node_systemd_unit_state{job="node-exporter",state="failed",name=~"postgresql\\.service|k3s\\.service|samba-smbd\\.service|nginx\\.service|victoriametrics\\.service|loki\\.service|tempo\\.service|influxdb2\\.service|alloy\\.service|smartd\\.service"} == 1'';
            "for" = "1m";
            labels = {
              severity = "critical";
              component = "systemd";
              host = "nas";
            };
            annotations = {
              summary = "Critical NAS service {{ $labels.name }} FAILED";
              description = "Systemd unit {{ $labels.name }} on ahara-nas is in failed state.";
            };
          }
          {
            alert = "K3sPodCrashLooping";
            expr = ''max_over_time(kube_pod_container_status_waiting_reason{reason="CrashLoopBackOff"}[5m]) == 1'';
            "for" = "5m";
            labels = {
              severity = "warning";
              component = "k3s";
              host = "nas";
            };
            annotations = {
              summary = "K3s pod {{ $labels.namespace }}/{{ $labels.pod }} is CrashLoopBackOff";
              description = "Container {{ $labels.container }} in {{ $labels.namespace }}/{{ $labels.pod }} has been CrashLoopBackOff for 5m.";
            };
          }
          {
            alert = "K3sContainerOomKilled";
            expr = ''kube_pod_container_status_last_terminated_reason{reason="OOMKilled"} == 1 and increase(kube_pod_container_status_restarts_total[15m]) > 0'';
            "for" = "0s";
            labels = {
              severity = "warning";
              component = "k3s";
              host = "nas";
            };
            annotations = {
              summary = "K3s container {{ $labels.namespace }}/{{ $labels.pod }} was OOMKilled";
              description = "Container {{ $labels.container }} in {{ $labels.namespace }}/{{ $labels.pod }} restarted due to OOMKill.";
            };
          }
          {
            alert = "K3sDeploymentUnavailable";
            expr = "kube_deployment_status_replicas_unavailable > 0";
            "for" = "10m";
            labels = {
              severity = "warning";
              component = "k3s";
              host = "nas";
            };
            annotations = {
              summary = "K3s deployment {{ $labels.namespace }}/{{ $labels.deployment }} has unavailable replicas";
              description = "Deployment {{ $labels.namespace }}/{{ $labels.deployment }} has {{ $value }} unavailable replicas for >10m.";
            };
          }
        ];
      }
      {
        name = "nas-certs-fleet";
        interval = "60s";
        rules = [
          {
            alert = "CertificateExpiringSoon";
            expr = "(nas_cert_expiry_timestamp_seconds - time()) < (14 * 86400)";
            "for" = "1h";
            labels = {
              severity = "warning";
              component = "certs";
              host = "nas";
            };
            annotations = {
              summary = "Certificate {{ $labels.name }} expires in <14 days";
              description = "Certificate {{ $labels.name }} on {{ $labels.host }} expires in {{ $value | humanizeDuration }}.";
            };
          }
          {
            alert = "CertificateExpiringCritical";
            expr = "(nas_cert_expiry_timestamp_seconds - time()) < (5 * 86400)";
            "for" = "15m";
            labels = {
              severity = "critical";
              component = "certs";
              host = "nas";
            };
            annotations = {
              summary = "Certificate {{ $labels.name }} expires in <5 days";
              description = "Certificate {{ $labels.name }} on {{ $labels.host }} expires in {{ $value | humanizeDuration }}.";
            };
          }
          {
            alert = "ApplianceUpdateRollback";
            expr = "increase(nas_update_rollback_total[1h]) > 0";
            "for" = "0s";
            labels = {
              severity = "warning";
              component = "deployment";
              host = "nas";
            };
            annotations = {
              summary = "ahara-nas auto-update rolled back";
              description = "nas-update rolled back a release after activation or health-check failure. Check journalctl -u nas-update.";
            };
          }
          {
            alert = "ApplianceUpdateQuarantined";
            expr = "nas_update_quarantined == 1";
            "for" = "0s";
            labels = {
              severity = "critical";
              component = "deployment";
              host = "nas";
            };
            annotations = {
              summary = "ahara-nas release quarantined after 3 failed attempts";
              description = "nas-update quarantined the current release SHA after exhausting retries. Push a fix to main or inspect journalctl -u nas-update.";
            };
          }
          {
            alert = "FleetApplianceDown";
            expr = ''up{job=~"gateway|trust"} == 0'';
            "for" = "5m";
            labels = {
              severity = "critical";
              component = "fleet";
            };
            annotations = {
              summary = "Core household appliance {{ $labels.job }} is DOWN";
              description = "Bare-metal vmagent on ahara-nas cannot scrape node_exporter on {{ $labels.job }} ({{ $labels.instance }}) for 5m.";
            };
          }
          {
            alert = "FleetSecondaryHostDown";
            expr = ''up{job=~"collector|devbox"} == 0'';
            "for" = "10m";
            labels = {
              severity = "warning";
              component = "fleet";
            };
            annotations = {
              summary = "Household host {{ $labels.job }} is unreachable";
              description = "Bare-metal vmagent on ahara-nas cannot scrape node_exporter on {{ $labels.job }} ({{ $labels.instance }}) for 10m.";
            };
          }
          {
            alert = "UnifiConfigDrift";
            expr = "gateway_unifi_drift_count > 0";
            "for" = "30m";
            labels = {
              severity = "warning";
              component = "network";
              host = "gateway";
            };
            annotations = {
              summary = "UniFi router config drifted from Git ({{ $value }} item(s))";
              description = "Periodic unifi-sync diff on gateway reports {{ $value }} config item(s) out of sync with ahara-vpn/unifi/config. Run `sudo unifi-sync diff` on gateway to inspect.";
            };
          }
          {
            alert = "UnifiDriftCheckFailed";
            expr = "gateway_unifi_check_success == 0";
            "for" = "1h";
            labels = {
              severity = "warning";
              component = "network";
              host = "gateway";
            };
            annotations = {
              summary = "UniFi drift check on gateway is failing";
              description = "unifi-drift-check.service on gateway could not query the UniFi controller or ahara-trust secret store for 1h. Inspect journalctl -u unifi-drift-check on gateway.";
            };
          }
        ];
      }
      {
        name = "nas-backups";
        interval = "5m";
        rules = [
          {
            alert = "NasBackupFailed";
            expr = "nas_backup_last_exit_code != 0";
            "for" = "15m";
            labels = {
              severity = "warning";
              component = "backup";
              host = "nas";
            };
            annotations = {
              summary = "NAS backup target {{ $labels.target }} failed";
              description = "Last run of restic backup target {{ $labels.target }} exited {{ $value }}. Check journalctl -u nas-backup-{{ $labels.target }}.";
            };
          }
          {
            alert = "NasLokiBackupStale";
            expr = ''nas_backup_last_success_timestamp_seconds{target="obs-loki"} > 0 and (time() - nas_backup_last_success_timestamp_seconds{target="obs-loki"}) > 86400'';
            "for" = "1h";
            labels = {
              severity = "warning";
              component = "backup";
              host = "nas";
            };
            annotations = {
              summary = "Loki forensic log backup has not succeeded in >24h";
              description = "obs-loki runs every 6h; last successful restic snapshot is more than 24 hours old.";
            };
          }
          {
            alert = "NasBackupStale";
            expr = ''nas_backup_last_success_timestamp_seconds{target=~"pg-broker|pg-quality|obs-metrics|ops-meta|music"} > 0 and (time() - nas_backup_last_success_timestamp_seconds{target=~"pg-broker|pg-quality|obs-metrics|ops-meta|music"}) > (10 * 86400)'';
            "for" = "2h";
            labels = {
              severity = "warning";
              component = "backup";
              host = "nas";
            };
            annotations = {
              summary = "NAS backup target {{ $labels.target }} is stale (>10d)";
              description = "Last successful restic backup for {{ $labels.target }} is older than 10 days.";
            };
          }
          {
            alert = "TrustSecretBackupFailed";
            expr = "trust_secret_backup_last_exit_code != 0";
            "for" = "15m";
            labels = {
              severity = "warning";
              component = "backup";
              host = "trust";
            };
            annotations = {
              summary = "ahara-trust secret store S3 backup failed";
              description = "trust-secret-backup.service exited {{ $value }} on ahara-trust.";
            };
          }
        ];
      }
    ];
  };

  rawFile = yaml.generate "nas-alert-rules.yaml" rulesDoc;
in
# Validate alert rule PromQL/MetricsQL syntax at Nix build time so broken rules
# never reach a host.
pkgs.runCommand "nas-alert-rules-checked.yaml"
  {
    nativeBuildInputs = [ pkgs.victoriametrics ];
  }
  ''
    vmalert -dryRun -rule=${rawFile} -rule.validateExpressions=true -rule.validateTemplates=true
    cp ${rawFile} "$out"
  ''
