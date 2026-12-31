# Native bare-metal observability storage & telemetry layer (Option A):
#   - InfluxDB 2 (stateful TSDB for house-sensors on :18086)
#   - VictoriaMetrics (stateful metrics TSDB on internal :18428)
#   - Loki (stateful log engine on internal :13100, gRPC :9095)
#   - Tempo (stateful trace engine on internal :3200, gRPC :9096, OTLP :14319/:14320)
#   - Single native Grafana Alloy (host systemd-journald + OTLP :14317/:14318 -> VM/Loki/Tempo)
#   - Envoy ingest-gateway (Cognito JWT + RBAC on external :8428/:3100/:4317/:4318)
#   - prometheus-node-exporter (ZFS/CPU/disk/systemd metrics on :9100)
#
# All stateful services run as the canonical `observability:observability`
# (2401:2401) user directly against /mnt/data/observability with ZERO
# DynamicUser, ZERO boot-SSD StateDirectory, and strict ConditionPathIsMountPoint
# guards so blank state can never be initialized onto the boot disk.
#
# Grafana (+ custom ahara-source-panel plugin, dashboards, Cognito OAuth, and
# secret-fetch) + vmagent remain in K3s owned by the ahara-observability repo.
{
  site,
  pkgs,
  ...
}:
let
  obs = site.observability;
  obsDir = site.storage.mounts.observability;
  yaml = pkgs.formats.yaml { };

  lokiConfig = yaml.generate "loki.yaml" {
    auth_enabled = false;
    server = {
      http_listen_address = "0.0.0.0";
      http_listen_port = obs.lokiInternalPort;
      grpc_listen_address = "127.0.0.1";
      grpc_listen_port = obs.lokiGrpcPort;
    };
    common = {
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
      grpc_listen_address = "127.0.0.1";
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
          url = "http://127.0.0.1:${toString obs.victoriametricsInternalPort}/api/v1/write";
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

    // Internal OTLP receiver (loopback for Envoy JWT gateway + K3s pods via cni0).
    otelcol.receiver.otlp "local" {
      grpc {
        endpoint = "0.0.0.0:${toString obs.alloyOtlpGrpcPort}"
      }

      http {
        endpoint = "0.0.0.0:${toString obs.alloyOtlpHttpPort}"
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
        url = "http://127.0.0.1:${toString obs.victoriametricsInternalPort}/api/v1/write"
      }
    }

    loki.write "local" {
      endpoint {
        url                 = "http://127.0.0.1:${toString obs.lokiInternalPort}/loki/api/v1/push"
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

  jwtAuthFilter = {
    name = "envoy.filters.http.jwt_authn";
    typed_config = {
      "@type" = "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication";
      providers.cognito = {
        issuer = obs.cognitoIssuer;
        forward = true;
        payload_in_metadata = "jwt_payload";
        remote_jwks = {
          http_uri = {
            uri = obs.cognitoJwksUri;
            cluster = "cognito_jwks";
            timeout = "5s";
          };
          cache_duration = "600s";
        };
      };
      rules = [
        {
          match.prefix = "/";
          requires.provider_name = "cognito";
        }
      ];
    };
  };

  rbacFilter = {
    name = "envoy.filters.http.rbac";
    typed_config = {
      "@type" = "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC";
      rules = {
        action = "ALLOW";
        policies.ingest-scope = {
          permissions = [ { any = true; } ];
          principals = [
            {
              metadata = {
                filter = "envoy.filters.http.jwt_authn";
                path = [
                  { key = "jwt_payload"; }
                  { key = "scope"; }
                ];
                value.string_match.contains = obs.ingestScope;
              };
            }
          ];
        };
      };
    };
  };

  routerFilter = {
    name = "envoy.filters.http.router";
    typed_config."@type" = "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router";
  };

  mkEnvoyListener =
    {
      name,
      port,
      cluster,
      codecType ? "AUTO",
    }:
    {
      inherit name;
      address.socket_address = {
        address = "0.0.0.0";
        port_value = port;
      };
      filter_chains = [
        {
          filters = [
            {
              name = "envoy.filters.network.http_connection_manager";
              typed_config = {
                "@type" =
                  "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager";
                stat_prefix = name;
                codec_type = codecType;
                route_config = {
                  inherit name;
                  virtual_hosts = [
                    {
                      inherit name;
                      domains = [ "*" ];
                      routes = [
                        {
                          match.prefix = "/";
                          route = {
                            inherit cluster;
                            timeout = "0s";
                          };
                        }
                      ];
                    }
                  ];
                };
                http_filters = [
                  jwtAuthFilter
                  rbacFilter
                  routerFilter
                ];
              };
            }
          ];
        }
      ];
    };

  mkLocalCluster =
    {
      name,
      port,
      http2 ? false,
    }:
    {
      inherit name;
      type = "STATIC";
      connect_timeout = "5s";
      load_assignment = {
        cluster_name = name;
        endpoints = [
          {
            lb_endpoints = [
              {
                endpoint.address.socket_address = {
                  address = "127.0.0.1";
                  port_value = port;
                };
              }
            ];
          }
        ];
      };
    }
    // (
      if http2 then
        {
          typed_extension_protocol_options."envoy.extensions.upstreams.http.v3.HttpProtocolOptions" = {
            "@type" = "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions";
            explicit_http_config.http2_protocol_options = { };
          };
        }
      else
        { }
    );

  envoyConfig = yaml.generate "observability-ingest-envoy.yaml" {
    node = {
      id = "ahara-ingest-gateway";
      cluster = "ahara-observability";
    };
    static_resources = {
      listeners = [
        (mkEnvoyListener {
          name = "victoriametrics";
          port = obs.victoriametricsIngestPort;
          cluster = "victoriametrics";
        })
        (mkEnvoyListener {
          name = "loki";
          port = obs.lokiIngestPort;
          cluster = "loki";
        })
        (mkEnvoyListener {
          name = "otlp_http";
          port = obs.otlpHttpIngestPort;
          cluster = "alloy_http";
        })
        (mkEnvoyListener {
          name = "otlp_grpc";
          port = obs.otlpGrpcIngestPort;
          cluster = "alloy_grpc";
          codecType = "HTTP2";
        })
      ];
      clusters = [
        (mkLocalCluster {
          name = "victoriametrics";
          port = obs.victoriametricsInternalPort;
        })
        (mkLocalCluster {
          name = "loki";
          port = obs.lokiInternalPort;
        })
        (mkLocalCluster {
          name = "alloy_http";
          port = obs.alloyOtlpHttpPort;
        })
        (mkLocalCluster {
          name = "alloy_grpc";
          port = obs.alloyOtlpGrpcPort;
          http2 = true;
        })
        {
          name = "cognito_jwks";
          type = "LOGICAL_DNS";
          connect_timeout = "5s";
          dns_lookup_family = "V4_ONLY";
          load_assignment = {
            cluster_name = "cognito_jwks";
            endpoints = [
              {
                lb_endpoints = [
                  {
                    endpoint.address.socket_address = {
                      address = obs.cognitoJwksHost;
                      port_value = 443;
                    };
                  }
                ];
              }
            ];
          };
          transport_socket = {
            name = "envoy.transport_sockets.tls";
            typed_config = {
              "@type" = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext";
              sni = obs.cognitoJwksHost;
            };
          };
        }
      ];
    };
    admin.address.socket_address = {
      address = "127.0.0.1";
      port_value = obs.envoyAdminPort;
    };
  };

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
      ExecStart = "${pkgs.influxdb2-server}/bin/influxd --bolt-path=${obsDir}/influxdb/influxd.bolt --engine-path=${obsDir}/influxdb/engine --sqlite-path=${obsDir}/influxdb/influxd.sqlite --http-bind-address=:${toString obs.influxdbPort}";
    };
  };

  systemd.services.victoriametrics = obsCommonUnit // {
    description = "VictoriaMetrics time-series storage engine";
    serviceConfig = obsCommonService // {
      ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0750 ${obsDir}/victoriametrics";
      ExecStart = "${pkgs.victoriametrics}/bin/victoria-metrics -storageDataPath=${obsDir}/victoriametrics -retentionPeriod=12 -httpListenAddr=0.0.0.0:${toString obs.victoriametricsInternalPort}";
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

  systemd.services.observability-ingest-gateway = {
    description = "Envoy JWT-authenticated observability ingest gateway";
    after = [
      "network-online.target"
      "zfs-mount.service"
      "zfs-ensure-datasets.service"
      "victoriametrics.service"
      "loki.service"
      "alloy.service"
    ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathIsMountPoint = obsDir;
    serviceConfig = {
      User = "observability";
      Group = "observability";
      Restart = "on-failure";
      RestartSec = "5s";
      NoNewPrivileges = true;
      PrivateTmp = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      ExecStart = "${pkgs.envoy}/bin/envoy -c ${envoyConfig}";
    };
  };
}
