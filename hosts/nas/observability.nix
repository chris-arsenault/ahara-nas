# Native bare-metal observability storage & telemetry layer:
#   - InfluxDB 2 (stateful TSDB for house-sensors on :18086)
#   - VictoriaMetrics (stateful metrics TSDB on standard :8428)
#   - Loki (stateful log engine on standard :3100, loopback gRPC :9095)
#   - Tempo (stateful trace engine on standard :3200, internal gRPC :9096, OTLP :14319/:14320)
#   - Single native Grafana Alloy (host systemd-journald + standard OTLP :4317/:4318 -> VM/Loki/Tempo)
#   - prometheus-node-exporter (ZFS/CPU/disk/systemd metrics on :9100)
#
# Network access is governed by the layered firewalls (ahara-vpn + host
# nftables) with no extra Envoy/Cognito JWT proxy layer; external AWS/LAN
# telemetry survives K3s outages directly.
#
# All stateful services run as the canonical `observability:observability`
# (2401:2401) user directly against /mnt/data/observability with ZERO
# DynamicUser, ZERO boot-SSD StateDirectory, and strict ConditionPathIsMountPoint
# guards so blank state can never be initialized onto the boot disk.
#
# Only Grafana (+ custom ahara-source-panel plugin, dashboards, Cognito OAuth,
# and secret-fetch) + vmagent run in K3s (owned by ahara-observability).
{
  site,
  pkgs,
  ...
}:
let
  obs = site.observability;
  obsDir = site.storage.mounts.observability;
  yaml = pkgs.formats.yaml { };

  # Official InfluxData static-pie 2.9.1 binary matching the existing house-sensors
  # KV migration level (nixpkgs 26.05 ships 2.7.12, which refuses 2.9.1 metadata).
  influxdb2_9_1 = pkgs.stdenvNoCC.mkDerivation rec {
    pname = "influxdb2-server";
    version = "2.9.1";
    src = pkgs.fetchurl {
      url = "https://dl.influxdata.com/influxdb/releases/influxdb2-${version}_linux_amd64.tar.gz";
      hash = "sha256-di5PyCXEOG4MUTjnw/kfx3gIHbK62h7EcGbnhr9V2f8=";
    };
    dontConfigure = true;
    dontBuild = true;
    installPhase = ''
      install -D -m 0755 influxd "$out/bin/influxd"
    '';
  };

  lokiConfig = yaml.generate "loki.yaml" {
    auth_enabled = false;
    server = {
      http_listen_address = "0.0.0.0";
      http_listen_port = obs.lokiPort;
      grpc_listen_address = "127.0.0.1";
      grpc_listen_port = obs.lokiGrpcPort;
    };
    common = {
      instance_addr = "127.0.0.1";
      path_prefix = "${obsDir}/loki";
      replication_factor = 1;
      ring.kvstore.store = "inmemory";
      storage.filesystem = {
        chunks_directory = "${obsDir}/loki/chunks";
        rules_directory = "${obsDir}/loki/rules";
      };
    };
    schema_config.configs = [
      {
        from = "2024-01-01";
        store = "tsdb";
        object_store = "filesystem";
        schema = "v13";
        index = {
          prefix = "index_";
          period = "24h";
        };
      }
    ];
    limits_config = {
      allow_structured_metadata = true;
      discover_log_levels = true;
      retention_period = "168h";
      volume_enabled = true;
    };
    pattern_ingester.enabled = true;
    compactor = {
      working_directory = "${obsDir}/loki/compactor";
      retention_enabled = true;
      delete_request_store = "filesystem";
    };
    analytics.reporting_enabled = false;
  };

  tempoConfig = yaml.generate "tempo.yaml" {
    server = {
      http_listen_address = "0.0.0.0";
      http_listen_port = obs.tempoHttpPort;
      grpc_listen_address = "0.0.0.0";
      grpc_listen_port = obs.tempoGrpcPort;
    };
    distributor.receivers.otlp.protocols = {
      grpc.endpoint = "127.0.0.1:${toString obs.tempoOtlpGrpcPort}";
      http.endpoint = "127.0.0.1:${toString obs.tempoOtlpHttpPort}";
    };
    storage.trace = {
      backend = "local";
      wal.path = "${obsDir}/tempo/wal";
      local.path = "${obsDir}/tempo/traces";
    };
    compactor.compaction.block_retention = "168h";
    metrics_generator.storage = {
      path = "${obsDir}/tempo/generator/wal";
      remote_write = [
        {
          url = "http://127.0.0.1:${toString obs.victoriametricsPort}/api/v1/write";
          send_exemplars = true;
        }
      ];
    };
    overrides.defaults.metrics_generator.processors = [
      "service-graphs"
      "span-metrics"
    ];
  };

  alloyConfig = pkgs.writeText "ahara-nas.alloy" ''
    logging {
      level  = "info"
      format = "logfmt"
    }

    // Host systemd-journald -> local Loki (survives K3s outages).
    loki.relabel "journal" {
      forward_to = []

      rule {
        source_labels = ["__journal__systemd_unit"]
        target_label  = "unit"
      }
      rule {
        source_labels = ["__journal_priority_keyword"]
        target_label  = "level"
      }
    }

    loki.source.journal "host" {
      forward_to    = [loki.write.local.receiver]
      relabel_rules = loki.relabel.journal.rules
      labels        = {
        host = "ahara-nas",
        job  = "systemd-journal",
      }
    }

    // Standard OTLP receiver (4317 gRPC, 4318 HTTP) for AWS/LAN/K3s producers.
    otelcol.receiver.otlp "local" {
      grpc {
        endpoint = "0.0.0.0:${toString obs.otlpGrpcPort}"
      }

      http {
        endpoint = "0.0.0.0:${toString obs.otlpHttpPort}"
      }

      output {
        metrics = [otelcol.processor.memory_limiter.local.input]
        logs    = [otelcol.processor.memory_limiter.local.input]
        traces  = [otelcol.processor.memory_limiter.local.input]
      }
    }

    otelcol.processor.memory_limiter "local" {
      check_interval = "1s"
      limit          = "192MiB"
      spike_limit    = "48MiB"

      output {
        metrics = [otelcol.processor.batch.local.input]
        logs    = [otelcol.processor.batch.local.input]
        traces  = [otelcol.processor.batch.local.input]
      }
    }

    otelcol.processor.batch "local" {
      timeout             = "5s"
      send_batch_size     = 8192
      send_batch_max_size = 16384

      output {
        metrics = [otelcol.exporter.prometheus.victoriametrics.input]
        logs    = [otelcol.exporter.loki.local.input]
        traces  = [otelcol.exporter.otlp.tempo.input]
      }
    }

    otelcol.exporter.prometheus "victoriametrics" {
      forward_to = [prometheus.remote_write.victoriametrics.receiver]
    }

    prometheus.remote_write "victoriametrics" {
      endpoint {
        url = "http://127.0.0.1:${toString obs.victoriametricsPort}/api/v1/write"
      }
    }

    loki.write "local" {
      endpoint {
        url                 = "http://127.0.0.1:${toString obs.lokiPort}/loki/api/v1/push"
        batch_wait          = "1s"
        batch_size          = "1MiB"
        remote_timeout      = "5s"
        min_backoff_period  = "500ms"
        max_backoff_period  = "30s"
        max_backoff_retries = 10
        name                = "loki"
      }
    }

    otelcol.exporter.loki "local" {
      forward_to = [loki.write.local.receiver]
    }

    otelcol.exporter.otlp "tempo" {
      timeout = "5s"

      client {
        endpoint = "127.0.0.1:${toString obs.tempoOtlpGrpcPort}"

        tls {
          insecure = true
        }
      }

      retry_on_failure {
        enabled          = true
        initial_interval = "1s"
        max_interval     = "30s"
        max_elapsed_time = "5m"
      }

      sending_queue {
        enabled           = true
        num_consumers     = 4
        queue_size        = 2000
        block_on_overflow = false
      }
    }
  '';

  obsCommonUnit = {
    after = [
      "network.target"
      "zfs-mount.service"
      "zfs-ensure-datasets.service"
    ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathIsMountPoint = obsDir;
  };

  obsCommonService = {
    User = "observability";
    Group = "observability";
    Restart = "on-failure";
    RestartSec = "5s";
    NoNewPrivileges = true;
    PrivateTmp = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    ReadWritePaths = [ obsDir ];
  };
in
{
  services.prometheus.exporters.node = {
    enable = true;
    listenAddress = "0.0.0.0";
    port = obs.nodeExporterPort;
    openFirewall = false;
    enabledCollectors = [
      "systemd"
      "zfs"
    ];
  };

  systemd.services.influxdb2 = obsCommonUnit // {
    description = "InfluxDB 2 time-series database (house-sensors)";
    serviceConfig = obsCommonService // {
      Environment = [
        "INFLUX_CONFIGS_PATH=${obsDir}/influxdb-config/influx-configs"
      ];
      ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0750 ${obsDir}/influxdb ${obsDir}/influxdb-config";
      ExecStart = "${influxdb2_9_1}/bin/influxd --bolt-path=${obsDir}/influxdb/influxd.bolt --engine-path=${obsDir}/influxdb/engine --sqlite-path=${obsDir}/influxdb/influxd.sqlite --http-bind-address=:${toString obs.influxdbPort}";
    };
  };

  systemd.services.victoriametrics = obsCommonUnit // {
    description = "VictoriaMetrics time-series storage engine";
    serviceConfig = obsCommonService // {
      ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0750 ${obsDir}/victoriametrics";
      ExecStart = "${pkgs.victoriametrics}/bin/victoria-metrics -storageDataPath=${obsDir}/victoriametrics -retentionPeriod=12 -httpListenAddr=0.0.0.0:${toString obs.victoriametricsPort}";
    };
  };

  systemd.services.loki = obsCommonUnit // {
    description = "Grafana Loki log storage engine";
    serviceConfig = obsCommonService // {
      ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0750 ${obsDir}/loki";
      ExecStart = "${pkgs.grafana-loki}/bin/loki -config.file=${lokiConfig}";
    };
  };

  systemd.services.tempo = obsCommonUnit // {
    description = "Grafana Tempo trace storage engine";
    after = obsCommonUnit.after ++ [ "victoriametrics.service" ];
    serviceConfig = obsCommonService // {
      ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0750 ${obsDir}/tempo";
      ExecStart = "${pkgs.tempo}/bin/tempo -config.file=${tempoConfig}";
    };
  };

  systemd.services.alloy = obsCommonUnit // {
    description = "Grafana Alloy host journald and OTLP telemetry collector";
    after = obsCommonUnit.after ++ [
      "victoriametrics.service"
      "loki.service"
      "tempo.service"
    ];
    serviceConfig = obsCommonService // {
      SupplementaryGroups = [ "systemd-journal" ];
      ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0750 ${obsDir}/alloy ${obsDir}/alloy/data";
      ExecStart = "${pkgs.grafana-alloy}/bin/alloy run --disable-reporting --server.http.listen-addr=0.0.0.0:${toString obs.alloyHttpPort} --storage.path=${obsDir}/alloy/data ${alloyConfig}";
    };
  };
}
