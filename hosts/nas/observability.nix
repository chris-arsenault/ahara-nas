# Native host observability:
#   - prometheus-node-exporter (replaces privileged pid:host container)
#   - Grafana Alloy shipping systemd-journald (ZFS, PostgreSQL 18, Samba,
#     Nginx, K3s, nas-update) to Loki for Grafana & agent `logcli` queries.
{ site, ... }:
let
  obs = site.observability;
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

  services.alloy.enable = true;

  environment.etc."alloy/config.alloy".text = ''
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
      forward_to    = [loki.write.nas_loki.receiver]
      relabel_rules = loki.relabel.journal.rules
      labels        = {
        host = "ahara-nas",
        job  = "systemd-journal",
      }
    }

    loki.write "nas_loki" {
      endpoint {
        url = "${obs.lokiPushUrl}"
      }
    }
  '';

  systemd.services.alloy.serviceConfig.SupplementaryGroups = [ "systemd-journal" ];
}
