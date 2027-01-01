# Native bare-metal observability storage, exporters, scraping & alerting layer:
#   - Storage: InfluxDB 2 (:18086), VictoriaMetrics (:8428), Loki (:3100), Tempo (:3200)
#   - Collector: Grafana Alloy (journald + OTLP :4317/:4318 -> VM/Loki/Tempo)
#   - Exporters:
#       * node_exporter (:9100, systemd + zfs + processes + textfile + default hwmon/rapl/edac/pressure)
#       * smartctl_exporter (:9633, SMART wear/temps/sectors/self-tests)
#       * ipmi_exporter (:9290, in-band /dev/ipmi0 PSU watts/fans/temps/SEL)
#       * postgres_exporter (:9187, native PG 18 connections/cache/WAL/bloat)
#       * zfs_exporter (:9134, pool/dataset/snapshot metrics)
#       * nas-textfile-metrics (60s timer: ZFS pool/vdev/scrub/snapshots,
#         systemd cgroup v2 per-service CPU/RAM/IO, Samba sessions, cert expiry,
#         maintenance timers & update rollbacks)
#   - Bare-metal scraping & alerting (survives K3s & Grafana outages):
#       * vmagent (:8429 -> VictoriaMetrics) scraping host, obs stack, K3s
#         kubelet/cAdvisor + kube-state-metrics, and household fleet
#       * vmalert (:8880) with build-time checked alert rule pack
#       * alertmanager (:9093) -> nas-alert-ses-bridge (:9094, AWS SES via Roles Anywhere)
#       * nas-heartbeat.timer (5m CloudWatch Dead Man's Switch via Roles Anywhere)
#
# All stateful services run as `observability:observability` (2401:2401)
# directly against /mnt/data/observability with strict ConditionPathIsMountPoint
# guards so blank state can never be initialized onto the boot disk.
{
  site,
  lib,
  pkgs,
  ...
}:
let
  obs = site.observability;
  obsDir = site.storage.mounts.observability;
  aws = site.aws;
  id = site.identity;
  n = site.network;
  pool = site.storage.poolName;
  yaml = pkgs.formats.yaml { };

  textfileDir = "/var/lib/node-exporter/textfile";
  k3sMetricsDir = "/run/ahara-observability";

  alertRulesFile = import ./alert-rules.nix { inherit pkgs site; };

  inherit
    (import ../../lib/aws-identity.nix {
      inherit pkgs;
      certificate = id.certificate;
      keyPath = id.key;
      inherit (aws)
        trustAnchorArn
        profileArn
        entryRoleArn
        roleArn
        region
        ;
      sessionName = "ahara-nas-alerts";
    })
    awsConfig
    ;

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
      retention_period = "720h";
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

  vmagentScrapeConfig = yaml.generate "vmagent-scrape.yaml" {
    global = {
      scrape_interval = "30s";
      scrape_timeout = "15s";
    };
    scrape_config_files = [ "${k3sMetricsDir}/scrape.d/*.yaml" ];
    scrape_configs = [
      {
        job_name = "node-exporter";
        static_configs = [
          {
            targets = [ "127.0.0.1:${toString obs.nodeExporterPort}" ];
            labels.host = "nas";
          }
        ];
      }
      {
        job_name = "smartctl-exporter";
        scrape_interval = "60s";
        static_configs = [
          {
            targets = [ "127.0.0.1:${toString obs.smartctlExporterPort}" ];
            labels.host = "nas";
          }
        ];
      }
      {
        job_name = "ipmi-exporter";
        scrape_interval = "30s";
        static_configs = [
          {
            targets = [ "127.0.0.1:${toString obs.ipmiExporterPort}" ];
            labels.host = "nas";
          }
        ];
      }
      {
        job_name = "postgres-exporter";
        static_configs = [
          {
            targets = [ "127.0.0.1:${toString obs.postgresExporterPort}" ];
            labels.host = "nas";
          }
        ];
      }
      {
        job_name = "zfs-exporter";
        scrape_interval = "60s";
        static_configs = [
          {
            targets = [ "127.0.0.1:${toString obs.zfsExporterPort}" ];
            labels.host = "nas";
          }
        ];
      }
      {
        job_name = "victoriametrics";
        static_configs = [ { targets = [ "127.0.0.1:${toString obs.victoriametricsPort}" ]; } ];
      }
      {
        job_name = "vmagent";
        static_configs = [ { targets = [ "127.0.0.1:${toString obs.vmagentPort}" ]; } ];
      }
      {
        job_name = "vmalert";
        static_configs = [ { targets = [ "127.0.0.1:${toString obs.vmalertPort}" ]; } ];
      }
      {
        job_name = "alertmanager";
        static_configs = [ { targets = [ "127.0.0.1:${toString obs.alertmanagerPort}" ]; } ];
      }
      {
        job_name = "loki";
        static_configs = [ { targets = [ "127.0.0.1:${toString obs.lokiPort}" ]; } ];
      }
      {
        job_name = "tempo";
        static_configs = [ { targets = [ "127.0.0.1:${toString obs.tempoHttpPort}" ]; } ];
      }
      {
        job_name = "alloy";
        static_configs = [ { targets = [ "127.0.0.1:${toString obs.alloyHttpPort}" ]; } ];
      }
      {
        job_name = "influxdb";
        metrics_path = "/metrics";
        static_configs = [ { targets = [ "127.0.0.1:${toString obs.influxdbPort}" ]; } ];
      }
      {
        job_name = "grafana";
        static_configs = [ { targets = [ "127.0.0.1:30038" ]; } ];
      }
      # Household appliance fleet node_exporters.
      {
        job_name = "gateway";
        static_configs = [
          {
            targets = [ "${n.gatewayIp}:9100" ];
            labels.host = "gateway";
          }
        ];
      }
      {
        job_name = "trust";
        static_configs = [
          {
            targets = [ "${n.trustApplianceIp}:9100" ];
            labels.host = "trust";
          }
        ];
      }
      {
        job_name = "collector";
        static_configs = [
          {
            targets = [ "${n.collectorIp}:9100" ];
            labels.host = "collector";
          }
        ];
      }
      {
        job_name = "devbox";
        static_configs = [
          {
            targets = [ "${n.devboxIp}:9100" ];
            labels.host = "devbox";
          }
        ];
      }
    ];
  };

  alertmanagerConfig = yaml.generate "alertmanager.yaml" {
    global = {
      resolve_timeout = "5m";
    };
    route = {
      receiver = "ses-email";
      group_by = [
        "alertname"
        "component"
        "host"
      ];
      group_wait = "30s";
      group_interval = "5m";
      repeat_interval = "12h";
      routes = [
        {
          matchers = [ ''severity="critical"'' ];
          receiver = "ses-email";
          group_wait = "15s";
          repeat_interval = "4h";
        }
      ];
    };
    receivers = [
      {
        name = "ses-email";
        webhook_configs = [
          {
            url = "http://127.0.0.1:${toString obs.alertSesBridgePort}/webhook";
            send_resolved = true;
          }
        ];
      }
    ];
  };

  # Lightweight stdlib Python webhook adapter: receives Alertmanager v4 JSON
  # payloads and sends crisp plaintext + HTML emails through AWS SES using the
  # appliance's Roles Anywhere credentials (zero static credentials on disk).
  alertSesBridgeScript = pkgs.writeText "nas-alert-ses-bridge.py" ''
    import html
    import json
    import os
    import subprocess
    import sys
    from http.server import BaseHTTPRequestHandler, HTTPServer

    PORT = int(os.environ.get("BRIDGE_PORT", "${toString obs.alertSesBridgePort}"))
    FROM_ADDR = os.environ.get("ALERT_FROM", "${aws.alertFrom}")
    TO_ADDR = os.environ.get("ALERT_TO", "${aws.alertTo}")
    REGION = os.environ.get("AWS_REGION", "${aws.region}")
    CERT_PATH = os.environ.get("IDENTITY_CERT", "${id.certificate}")
    AWS_BIN = "${pkgs.awscli2}/bin/aws"


    def format_email(payload):
        status = payload.get("status", "firing").upper()
        alerts = payload.get("alerts", [])
        common_labels = payload.get("commonLabels", {})
        severity = common_labels.get("severity", "warning").upper()
        alertname = common_labels.get("alertname", "Alert")
        host = common_labels.get("host", "ahara-nas")

        subject = f"[{status}][{severity}] {alertname} ({host})"
        text_lines = [f"Status: {status}", f"Severity: {severity}", f"Count: {len(alerts)}", ""]
        html_rows = []

        for a in alerts:
            labels = a.get("labels", {})
            ann = a.get("annotations", {})
            name = labels.get("alertname", alertname)
            sev = labels.get("severity", severity)
            summary = ann.get("summary") or name
            desc = ann.get("description") or ""
            started = a.get("startsAt", "")
            text_lines.append(f"- [{sev.upper()}] {summary}")
            if desc:
                text_lines.append(f"  {desc}")
            text_lines.append(f"  Labels: {json.dumps(labels, sort_keys=True)}")
            if started:
                text_lines.append(f"  Started: {started}")
            text_lines.append("")

            badge_color = "#b3261e" if sev == "critical" else "#a8620a"
            html_rows.append(
                f"<tr>"
                f"<td style='padding:8px;border-bottom:1px solid #e0e3e8;'><span style='background:{badge_color};color:#fff;padding:2px 6px;border-radius:4px;font-size:12px;'>{html.escape(sev.upper())}</span></td>"
                f"<td style='padding:8px;border-bottom:1px solid #e0e3e8;'><strong>{html.escape(summary)}</strong><br><span style='color:#555;'>{html.escape(desc)}</span></td>"
                f"<td style='padding:8px;border-bottom:1px solid #e0e3e8;font-family:monospace;font-size:12px;'>{html.escape(labels.get('host', host))} / {html.escape(labels.get('component', '-'))}</td>"
                f"</tr>"
            )

        rows_html = "".join(html_rows)
        text_lines.append("Console: https://manage.local.ahara.io")
        html_body = (
            "<html><body style='font-family:-apple-system,Segoe UI,sans-serif;color:#16181c;'>"
            f"<h2 style='margin:0 0 8px;'>{html.escape(subject)}</h2>"
            "<table style='border-collapse:collapse;width:100%;font-size:14px;'>"
            "<thead><tr><th align='left' style='padding:8px;border-bottom:2px solid #ccc;'>Severity</th>"
            "<th align='left' style='padding:8px;border-bottom:2px solid #ccc;'>Detail</th>"
            "<th align='left' style='padding:8px;border-bottom:2px solid #ccc;'>Target</th></tr></thead>"
            f"<tbody>{rows_html}</tbody></table>"
            "<p style='margin-top:16px;color:#5f6672;font-size:12px;'>Manage console: https://manage.local.ahara.io</p>"
            "</body></html>"
        )
        return subject, "\n".join(text_lines), html_body


    def send_ses(subject, text_body, html_body):
        if not os.path.exists(CERT_PATH):
            print(f"alert-ses-bridge: identity cert {CERT_PATH} absent; logged only: {subject}", flush=True)
            return
        msg = json.dumps({
            "Subject": {"Data": subject, "Charset": "UTF-8"},
            "Body": {
                "Text": {"Data": text_body, "Charset": "UTF-8"},
                "Html": {"Data": html_body, "Charset": "UTF-8"},
            },
        })
        dest = json.dumps({"ToAddresses": [TO_ADDR]})
        res = subprocess.run(
            [
                AWS_BIN,
                "ses",
                "send-email",
                "--region",
                REGION,
                "--from",
                f"Ahara NAS <{FROM_ADDR}>",
                "--destination",
                dest,
                "--message",
                msg,
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            raise RuntimeError(f"aws ses send-email failed ({res.returncode}): {res.stderr.strip()}")
        print(f"alert-ses-bridge: sent email: {subject}", flush=True)


    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            sys.stdout.write(f"alert-ses-bridge: {fmt % args}\n")
            sys.stdout.flush()

        def do_GET(self):
            if self.path == "/healthz":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok\n")
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            if self.path != "/webhook":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 2 * 1024 * 1024))
            try:
                payload = json.loads(raw.decode("utf-8"))
                subject, text_body, html_body = format_email(payload)
                send_ses(subject, text_body, html_body)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"sent\n")
            except Exception as exc:
                print(f"alert-ses-bridge: ERROR: {exc}", file=sys.stderr, flush=True)
                self.send_response(500)
                self.end_headers()
                self.wfile.write(str(exc).encode("utf-8"))


    if __name__ == "__main__":
        HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
  '';

  # Custom host textfile metrics collector: ZFS pool/vdev/scrub/snapshots,
  # bare-metal systemd cgroup v2 per-service CPU/RAM/IO, Samba sessions,
  # TLS/SPIFFE cert expiry, maintenance timer status, and update rollbacks.
  textfileCollectorScript = pkgs.writeText "nas-textfile-metrics.py" ''
    import datetime
    import json
    import os
    import re
    import subprocess
    import time

    OUT_FILE = "${textfileDir}/nas_custom.prom"
    POOL = "${pool}"
    UNITS = [
        "postgresql.service",
        "k3s.service",
        "victoriametrics.service",
        "loki.service",
        "tempo.service",
        "influxdb2.service",
        "alloy.service",
        "samba-smbd.service",
        "nginx.service",
        "vmagent.service",
        "vmalert.service",
        "alertmanager.service",
        "smartd.service",
    ]
    TIMERS = [
        "zfs-scrub-" + POOL + ".timer",
        "zfs-trim.timer",
        "nas-update.timer",
        "nix-gc.timer",
        "ahara-enroll.timer",
        "pg-prune-engineering-quality.timer",
        "nas-backup-obs-loki.timer",
        "nas-backup-pg-broker.timer",
        "nas-backup-pg-quality.timer",
        "nas-backup-obs-metrics.timer",
        "nas-backup-ops-meta.timer",
        "nas-backup-music.timer",
        "nas-backup-prune.timer",
    ]
    CERTS = {
        "wildcard": "${site.tls.certificate}",
        "machine-identity": "${id.certificate}",
    }

    lines = []


    def run(cmd, timeout=15):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.returncode, r.stdout
        except Exception:
            return 1, ""


    def esc(val):
        return str(val).replace("\\", "\\\\").replace('"', '\\"')


    # 1. ZFS pool, vdev, scrub & snapshot metrics
    rc, out = run(["${pkgs.zfs}/bin/zpool", "list", "-H", "-p", "-o", "name,size,alloc,free,frag,health", POOL])
    if rc == 0 and out.strip():
        parts = out.strip().split("\t")
        if len(parts) >= 6:
            name, size, alloc, free, frag, health = parts[:6]
            health_map = {"ONLINE": 0, "DEGRADED": 1, "FAULTED": 2, "OFFLINE": 3, "UNAVAIL": 4, "REMOVED": 5}
            hval = health_map.get(health.upper(), 9)
            lines.append(f'nas_zfs_pool_health{{pool="{esc(name)}"}} {hval}')
            if size.isdigit():
                lines.append(f'nas_zfs_pool_size_bytes{{pool="{esc(name)}"}} {size}')
            if alloc.isdigit():
                lines.append(f'nas_zfs_pool_alloc_bytes{{pool="{esc(name)}"}} {alloc}')
            if free.isdigit():
                lines.append(f'nas_zfs_pool_free_bytes{{pool="{esc(name)}"}} {free}')
            frag_clean = frag.rstrip("%")
            if frag_clean.isdigit():
                lines.append(f'nas_zfs_pool_fragmentation_pct{{pool="{esc(name)}"}} {frag_clean}')

    rc, status_out = run(["${pkgs.zfs}/bin/zpool", "status", "-p", POOL])
    if rc == 0 and status_out:
        # Parse scrub completion timestamp & errors
        m_scrub = re.search(
            r"scan:\s+scrub repaired\s+\S+\s+in\s+.+?\s+with\s+(\d+)\s+errors\s+on\s+(.+)",
            status_out,
        )
        if m_scrub:
            scrub_errs = int(m_scrub.group(1))
            lines.append(f'nas_zfs_last_scrub_errors{{pool="{esc(POOL)}"}} {scrub_errs}')
            date_str = m_scrub.group(2).strip()
            for fmt in ("%a %b %d %H:%M:%S %Y", "%a %b  %d %H:%M:%S %Y"):
                try:
                    dt = datetime.datetime.strptime(re.sub(r"\s+", " ", date_str), fmt)
                    ts = int(dt.replace(tzinfo=datetime.timezone.utc).timestamp())
                    lines.append(f'nas_zfs_last_scrub_timestamp_seconds{{pool="{esc(POOL)}"}} {ts}')
                    break
                except Exception:
                    pass

        # Parse per-vdev READ / WRITE / CKSUM errors
        in_cfg = False
        for raw_line in status_out.splitlines():
            if raw_line.strip().startswith("NAME") and "STATE" in raw_line and "CKSUM" in raw_line:
                in_cfg = True
                continue
            if in_cfg:
                if not raw_line.strip() or raw_line.startswith("errors:"):
                    in_cfg = False
                    continue
                cols = raw_line.split()
                if len(cols) >= 5 and cols[2].isdigit() and cols[3].isdigit() and cols[4].isdigit():
                    vdev = cols[0]
                    lines.append(f'nas_zfs_vdev_errors{{pool="{esc(POOL)}",vdev="{esc(vdev)}",type="read"}} {cols[2]}')
                    lines.append(f'nas_zfs_vdev_errors{{pool="{esc(POOL)}",vdev="{esc(vdev)}",type="write"}} {cols[3]}')
                    lines.append(f'nas_zfs_vdev_errors{{pool="{esc(POOL)}",vdev="{esc(vdev)}",type="cksum"}} {cols[4]}')

    # Per-dataset snapshot count & latest snapshot timestamp
    rc, snap_out = run(["${pkgs.zfs}/bin/zfs", "list", "-H", "-p", "-t", "snapshot", "-o", "name,creation", "-r", POOL])
    if rc == 0 and snap_out.strip():
        counts = {}
        latest = {}
        for sline in snap_out.strip().splitlines():
            parts = sline.split("\t")
            if len(parts) == 2 and "@" in parts[0] and parts[1].isdigit():
                ds = parts[0].split("@", 1)[0]
                ts = int(parts[1])
                counts[ds] = counts.get(ds, 0) + 1
                if ts > latest.get(ds, 0):
                    latest[ds] = ts
        for ds, cnt in sorted(counts.items()):
            lines.append(f'nas_zfs_dataset_snapshot_count{{dataset="{esc(ds)}"}} {cnt}')
            lines.append(f'nas_zfs_dataset_latest_snapshot_timestamp_seconds{{dataset="{esc(ds)}"}} {latest[ds]}')

    # 2. Bare-metal systemd cgroup v2 per-service resource segmentation
    for unit in UNITS:
        cg = f"/sys/fs/cgroup/system.slice/{unit}"
        active = 1 if os.path.isdir(cg) else 0
        lines.append(f'nas_service_cgroup_present{{unit="{esc(unit)}"}} {active}')
        if not active:
            continue
        try:
            with open(f"{cg}/memory.current", "r") as f:
                mem = f.read().strip()
                if mem.isdigit():
                    lines.append(f'nas_service_memory_current_bytes{{unit="{esc(unit)}"}} {mem}')
        except Exception:
            pass
        try:
            with open(f"{cg}/cpu.stat", "r") as f:
                for cl in f:
                    if cl.startswith("usage_usec "):
                        usec = int(cl.split()[1])
                        lines.append(f'nas_service_cpu_seconds_total{{unit="{esc(unit)}"}} {usec / 1_000_000.0:.6f}')
                        break
        except Exception:
            pass
        try:
            rbytes = 0
            wbytes = 0
            with open(f"{cg}/io.stat", "r") as f:
                for il in f:
                    for tok in il.split():
                        if tok.startswith("rbytes="):
                            rbytes += int(tok.split("=", 1)[1])
                        elif tok.startswith("wbytes="):
                            wbytes += int(tok.split("=", 1)[1])
            lines.append(f'nas_service_io_read_bytes_total{{unit="{esc(unit)}"}} {rbytes}')
            lines.append(f'nas_service_io_write_bytes_total{{unit="{esc(unit)}"}} {wbytes}')
        except Exception:
            pass

    # 3. Samba active sessions & open files
    rc, smb_out = run(["${pkgs.samba4Full}/bin/smbstatus", "--json"])
    if rc == 0 and smb_out.strip():
        try:
            data = json.loads(smb_out)
            sessions = len(data.get("sessions", {}))
            open_files = len(data.get("open_files", {}))
            lines.append(f"nas_samba_active_sessions {sessions}")
            lines.append(f"nas_samba_open_files {open_files}")
        except Exception:
            pass

    # 4. TLS & SPIFFE certificate expiry timestamps
    for cname, cpath in CERTS.items():
        if os.path.isfile(cpath):
            rc, c_out = run(["${pkgs.openssl}/bin/openssl", "x509", "-in", cpath, "-noout", "-enddate"])
            if rc == 0 and "notAfter=" in c_out:
                raw_dt = c_out.strip().split("notAfter=", 1)[1]
                try:
                    dt = datetime.datetime.strptime(re.sub(r"\s+", " ", raw_dt), "%b %d %H:%M:%S %Y %Z")
                    ts = int(dt.replace(tzinfo=datetime.timezone.utc).timestamp())
                    lines.append(f'nas_cert_expiry_timestamp_seconds{{host="nas",name="{esc(cname)}"}} {ts}')
                except Exception:
                    pass

    # 5. Maintenance timers & nas-update rollback status
    for timer in TIMERS:
        rc, t_out = run([
            "${pkgs.systemd}/bin/systemctl",
            "show",
            timer,
            "--property=LastTriggerUSec,NextElapseUSecRealtime,Triggers",
        ])
        if rc == 0 and t_out:
            props = {}
            for tl in t_out.splitlines():
                if "=" in tl:
                    k, v = tl.split("=", 1)
                    props[k] = v
            svc = props.get("Triggers", "")
            if svc:
                rc2, s_out = run(["${pkgs.systemd}/bin/systemctl", "show", svc, "--property=ExecMainStatus"])
                if rc2 == 0 and "ExecMainStatus=" in s_out:
                    st = s_out.strip().split("=", 1)[1]
                    if st.isdigit():
                        lines.append(f'nas_timer_last_exit_code{{unit="{esc(timer)}"}} {st}')

    try:
        with open("/var/lib/nas-update/status.json", "r") as f:
            upd = json.load(f)
            lines.append(f'nas_update_rollback_total {int(upd.get("rollbacks", 0))}')
            lines.append(f'nas_update_last_timestamp_seconds {int(upd.get("timestamp", 0))}')
            lines.append(f'nas_update_quarantined {int(upd.get("quarantined", 0))}')
    except Exception:
        lines.append("nas_update_rollback_total 0")
        lines.append("nas_update_quarantined 0")

    # 6. Unified restic backup per-target telemetry
    backup_dir = "/var/lib/ahara-nas/backups"
    if os.path.isdir(backup_dir):
        for fname in sorted(os.listdir(backup_dir)):
            if not fname.endswith(".json"):
                continue
            try:
                with open(os.path.join(backup_dir, fname), "r") as bf:
                    b = json.load(bf)
                t = esc(b.get("target") or fname[:-5])
                lines.append(f'nas_backup_last_run_timestamp_seconds{{target="{t}"}} {int(b.get("timestamp", 0))}')
                lines.append(f'nas_backup_last_success_timestamp_seconds{{target="{t}"}} {int(b.get("last_success_timestamp", 0))}')
                lines.append(f'nas_backup_last_exit_code{{target="{t}"}} {int(b.get("exit_code", 1))}')
                lines.append(f'nas_backup_latest_bytes{{target="{t}"}} {int(b.get("total_bytes", 0))}')
                lines.append(f'nas_backup_snapshot_count{{target="{t}"}} {int(b.get("snapshot_count", 0))}')
            except Exception:
                continue

    os.makedirs(os.path.dirname(OUT_FILE), exist_ok=True)
    tmp = f"{OUT_FILE}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, OUT_FILE)
  '';

  k3sScrapeConfig = yaml.generate "k3s-scrape.yaml" [
    {
      job_name = "k3s-cadvisor";
      scheme = "https";
      metrics_path = "/api/v1/nodes/${site.host.name}/proxy/metrics/cadvisor";
      bearer_token_file = "${k3sMetricsDir}/k3s-token";
      tls_config.ca_file = "${k3sMetricsDir}/k3s-ca.crt";
      static_configs = [
        {
          targets = [ "127.0.0.1:${toString site.k3s.apiPort}" ];
          labels.host = "nas";
        }
      ];
    }
    {
      job_name = "k3s-kubelet-resource";
      scheme = "https";
      metrics_path = "/api/v1/nodes/${site.host.name}/proxy/metrics/resource";
      bearer_token_file = "${k3sMetricsDir}/k3s-token";
      tls_config.ca_file = "${k3sMetricsDir}/k3s-ca.crt";
      static_configs = [
        {
          targets = [ "127.0.0.1:${toString site.k3s.apiPort}" ];
          labels.host = "nas";
        }
      ];
    }
    {
      job_name = "kube-state-metrics";
      scheme = "https";
      metrics_path = "/api/v1/namespaces/ahara-observability/services/kube-state-metrics:http-metrics/proxy/metrics";
      bearer_token_file = "${k3sMetricsDir}/k3s-token";
      tls_config.ca_file = "${k3sMetricsDir}/k3s-ca.crt";
      static_configs = [
        {
          targets = [ "127.0.0.1:${toString site.k3s.apiPort}" ];
          labels.host = "nas";
        }
      ];
    }
  ];

  # Sync the K3s read-only metrics token, CA cert, and dynamic scrape config
  # for bare-metal vmagent. Using scrape_config_files ensures vmagent starts
  # cleanly before K3s is ready and picks up K3s scraping automatically.
  syncK3sMetricsToken = pkgs.writeShellApplication {
    name = "nas-sync-k3s-metrics-token";
    runtimeInputs = with pkgs; [
      coreutils
      kubectl
    ];
    text = ''
      set -euo pipefail
      export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
      install -d -m 0750 -o observability -g observability ${k3sMetricsDir} ${k3sMetricsDir}/scrape.d
      [ -r "$KUBECONFIG" ] || exit 0
      ca_b64=$(kubectl get secret -n kube-system nas-metrics-reader-token -o jsonpath='{.data.ca\.crt}' 2>/dev/null || true)
      tok_b64=$(kubectl get secret -n kube-system nas-metrics-reader-token -o jsonpath='{.data.token}' 2>/dev/null || true)
      [ -n "$ca_b64" ] && [ -n "$tok_b64" ] || exit 0
      printf '%s' "$ca_b64" | base64 -d > "${k3sMetricsDir}/k3s-ca.crt.tmp"
      printf '%s' "$tok_b64" | base64 -d > "${k3sMetricsDir}/k3s-token.tmp"
      chown observability:observability "${k3sMetricsDir}/k3s-ca.crt.tmp" "${k3sMetricsDir}/k3s-token.tmp"
      chmod 0640 "${k3sMetricsDir}/k3s-ca.crt.tmp" "${k3sMetricsDir}/k3s-token.tmp"
      mv -f "${k3sMetricsDir}/k3s-ca.crt.tmp" "${k3sMetricsDir}/k3s-ca.crt"
      mv -f "${k3sMetricsDir}/k3s-token.tmp" "${k3sMetricsDir}/k3s-token"
      ln -sfn "${k3sScrapeConfig}" "${k3sMetricsDir}/scrape.d/k3s.yaml"
    '';
  };

  heartbeatScript = pkgs.writeShellApplication {
    name = "nas-heartbeat";
    runtimeInputs = with pkgs; [ awscli2 ];
    text = ''
      set -euo pipefail
      aws cloudwatch put-metric-data \
        --region "${aws.region}" \
        --namespace "Ahara/NAS" \
        --metric-name "Heartbeat" \
        --dimensions "Host=nas" \
        --value 1 \
        --unit Count
    '';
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
  systemd.tmpfiles.rules = [
    "d ${textfileDir} 0755 root root -"
    "d ${k3sMetricsDir} 0750 observability observability -"
    "d ${k3sMetricsDir}/scrape.d 0750 observability observability -"
  ];

  # 1. Host node_exporter (includes default hwmon, rapl, edac, pressure,
  #    diskstats, filesystem, netdev + enabled systemd, zfs, processes, textfile).
  services.prometheus.exporters.node = {
    enable = true;
    listenAddress = "0.0.0.0";
    port = obs.nodeExporterPort;
    openFirewall = false;
    enabledCollectors = [
      "systemd"
      "zfs"
      "processes"
      "textfile"
    ];
    extraFlags = [ "--collector.textfile.directory=${textfileDir}" ];
  };

  # 2. SMART exporter (wear, temps, reallocated/pending/CRC errors, self-tests).
  services.prometheus.exporters.smartctl = {
    enable = true;
    listenAddress = "127.0.0.1";
    port = obs.smartctlExporterPort;
    openFirewall = false;
    maxInterval = "120s";
  };

  # 3. Supermicro IPMI exporter (in-band /dev/ipmi0: PSU watts, fans, temps, SEL).
  services.prometheus.exporters.ipmi = {
    enable = true;
    listenAddress = "127.0.0.1";
    port = obs.ipmiExporterPort;
    openFirewall = false;
  };
  systemd.services.prometheus-ipmi-exporter = {
    unitConfig.ConditionPathExists = "/dev/ipmi0";
    serviceConfig = {
      # NixOS defaults PrivateDevices=true and DynamicUser=true, which hides
      # /dev/ipmi0 from in-band FreeIPMI collection on the Supermicro BMC.
      PrivateDevices = lib.mkForce false;
      DeviceAllow = lib.mkForce [ "/dev/ipmi0 rw" ];
      DynamicUser = lib.mkForce false;
      User = lib.mkForce "root";
      Group = lib.mkForce "root";
    };
  };

  # 4. PostgreSQL 18 exporter (local peer socket via pg_monitor/postgres).
  services.prometheus.exporters.postgres = {
    enable = true;
    listenAddress = "127.0.0.1";
    port = obs.postgresExporterPort;
    openFirewall = false;
    runAsLocalSuperUser = true;
  };
  systemd.services.prometheus-postgres-exporter = {
    after = [ "postgresql.service" ];
    wants = [ "postgresql.service" ];
    unitConfig.ConditionPathIsMountPoint = site.storage.mounts.postgres;
  };

  # 5. ZFS exporter (dataset usage, quotas, compression ratios, snapshots).
  services.prometheus.exporters.zfs = {
    enable = true;
    listenAddress = "127.0.0.1";
    port = obs.zfsExporterPort;
    openFirewall = false;
    pools = [ pool ];
    extraFlags = [ "--collector.dataset-snapshot" ];
  };
  systemd.services.prometheus-zfs-exporter = {
    after = [
      "zfs-mount.service"
      "zfs-ensure-datasets.service"
    ];
    unitConfig.ConditionPathIsMountPoint = obsDir;
  };

  # 6. Custom host textfile metrics (ZFS pool/vdev/scrub, systemd cgroup v2
  #    workload segmentation, Samba sessions, cert expiry, timers, rollbacks).
  systemd.services.nas-textfile-metrics = {
    description = "Collect custom ZFS, systemd workload, Samba, cert, and timer metrics";
    after = [ "multi-user.target" ];
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${pkgs.python3}/bin/python3 ${textfileCollectorScript}";
    };
  };
  systemd.timers.nas-textfile-metrics = {
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnActiveSec = "30s";
      OnUnitActiveSec = "60s";
      AccuracySec = "5s";
    };
  };

  # 7. Sync K3s read-only metrics token for bare-metal vmagent.
  systemd.services.nas-sync-k3s-metrics-token = {
    description = "Sync K3s read-only metrics token for bare-metal vmagent";
    after = [ "k3s.service" ];
    serviceConfig = {
      Type = "oneshot";
      ExecStart = lib.getExe syncK3sMetricsToken;
    };
  };
  systemd.timers.nas-sync-k3s-metrics-token = {
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnActiveSec = "1min";
      OnUnitActiveSec = "5min";
    };
  };

  # 8. Stateful TSDB / log / trace engines (unchanged storage layout).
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

  # 9. Native bare-metal vmagent (scrapes host, K3s, and fleet -> VictoriaMetrics;
  #    survives K3s outages).
  systemd.services.vmagent = obsCommonUnit // {
    description = "VictoriaMetrics bare-metal scrape agent";
    after = obsCommonUnit.after ++ [ "victoriametrics.service" ];
    serviceConfig = obsCommonService // {
      ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0750 ${obsDir}/vmagent-host";
      ExecStart = builtins.concatStringsSep " " [
        "${pkgs.victoriametrics}/bin/vmagent"
        "-httpListenAddr=127.0.0.1:${toString obs.vmagentPort}"
        "-promscrape.config=${vmagentScrapeConfig}"
        "-promscrape.configCheckInterval=30s"
        "-remoteWrite.url=http://127.0.0.1:${toString obs.victoriametricsPort}/api/v1/write"
        "-remoteWrite.tmpDataPath=${obsDir}/vmagent-host"
      ];
    };
  };

  # 10. Native bare-metal vmalert + Alertmanager + SES email bridge.
  systemd.services.vmalert = obsCommonUnit // {
    description = "VictoriaMetrics bare-metal alert rule evaluator";
    after = obsCommonUnit.after ++ [
      "victoriametrics.service"
      "alertmanager.service"
    ];
    serviceConfig = obsCommonService // {
      ExecStart = builtins.concatStringsSep " " [
        "${pkgs.victoriametrics}/bin/vmalert"
        "-httpListenAddr=127.0.0.1:${toString obs.vmalertPort}"
        "-rule=${alertRulesFile}"
        "-datasource.url=http://127.0.0.1:${toString obs.victoriametricsPort}"
        "-notifier.url=http://127.0.0.1:${toString obs.alertmanagerPort}"
        "-remoteWrite.url=http://127.0.0.1:${toString obs.victoriametricsPort}"
        "-remoteRead.url=http://127.0.0.1:${toString obs.victoriametricsPort}"
        "-external.url=https://manage.${site.tls.internalDomain}"
      ];
    };
  };

  systemd.services.alertmanager = obsCommonUnit // {
    description = "Bare-metal Alertmanager for NAS and household fleet alerts";
    after = obsCommonUnit.after ++ [ "nas-alert-ses-bridge.service" ];
    serviceConfig = obsCommonService // {
      ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0750 ${obsDir}/alertmanager";
      ExecStart = builtins.concatStringsSep " " [
        "${pkgs.prometheus-alertmanager}/bin/alertmanager"
        "--config.file=${alertmanagerConfig}"
        "--storage.path=${obsDir}/alertmanager"
        "--web.listen-address=127.0.0.1:${toString obs.alertmanagerPort}"
        "--cluster.listen-address="
      ];
    };
  };

  systemd.services.nas-alert-ses-bridge = {
    description = "Alertmanager webhook to AWS SES email bridge (Roles Anywhere)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    serviceConfig = {
      Type = "simple";
      ExecStart = "${pkgs.python3}/bin/python3 ${alertSesBridgeScript}";
      Environment = [
        "HOME=/tmp"
        "AWS_CONFIG_FILE=${awsConfig}"
        "BRIDGE_PORT=${toString obs.alertSesBridgePort}"
        "ALERT_FROM=${aws.alertFrom}"
        "ALERT_TO=${aws.alertTo}"
        "AWS_REGION=${aws.region}"
        "IDENTITY_CERT=${id.certificate}"
      ];
      Path = [ pkgs.bash ];
      ReadOnlyPaths = [ "-${id.dir}" ];
      Restart = "on-failure";
      RestartSec = "5s";
      NoNewPrivileges = true;
      PrivateTmp = true;
      ProtectSystem = "strict";
      ProtectHome = true;
    };
  };

  # 11. Dead Man's Switch heartbeat to CloudWatch (fires AWS alarm if NAS goes dark >15m).
  systemd.services.nas-heartbeat = {
    description = "Publish 5-minute NAS Dead Man's Switch heartbeat to CloudWatch";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    unitConfig.ConditionPathExists = id.certificate;
    serviceConfig = {
      Type = "oneshot";
      ExecStart = lib.getExe heartbeatScript;
      Environment = [
        "HOME=/tmp"
        "AWS_CONFIG_FILE=${awsConfig}"
      ];
      Path = [ pkgs.bash ];
      LoadCredential = [ "ahara-identity-key:${id.key}" ];
      NoNewPrivileges = true;
      PrivateTmp = true;
      ProtectSystem = "strict";
      ProtectHome = true;
    };
  };
  systemd.timers.nas-heartbeat = {
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnActiveSec = "2min";
      OnUnitActiveSec = "5min";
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
