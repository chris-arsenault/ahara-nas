# Fast core host VM suite (no K3s/Loki/Tempo/InfluxDB/PG18 startup overhead).
# Proves networking/firewall, missing-dataset safety, Nginx TLS + :8440 mTLS
# console-api auth boundaries, Samba, bare-metal metrics, and Alertmanager -> SES bridge.
{ pkgs }:
let
  base = import ./nas-vm-base.nix { inherit pkgs; };
in
base.mkNasVm {
  name = "nas-vm-core";
  memorySize = 2048;
  testScript = ''
    start_all()
    nas.wait_for_unit("multi-user.target")
    nas.wait_for_unit("test-certificate.service")

    with subtest("1. interface renamed by MAC and firewall source-pinned"):
        nas.wait_until_succeeds("ip link show lan0")
        nas.wait_until_succeeds("ip -4 addr show lan0 | grep -qF 'inet 192.168.66.3/24'")
        nas.succeed("ip route show default | grep -q 'via 192.168.66.1'")
        nas.succeed(
            "nft list ruleset | grep -F 'nas:ssh-admin' | "
            "grep -qF 'ip saddr 192.168.67.2 tcp dport 22'"
        )
        nas.succeed(
            "nft list ruleset | grep -F 'nas:console-api' | "
            "grep -qF 'ip saddr 192.168.67.2 tcp dport 8440'"
        )
        nas.fail("nft list ruleset | grep -F 'nas:ssh-admin' | grep -qF '192.168.65.0/24'")
        nas.succeed(
            "nft list ruleset | grep -F 'nas:sulion-node' | "
            "grep -qF 'ip saddr 192.168.66.4 tcp dport 30081'"
        )
        nas.succeed(
            "nft list ruleset | grep -F 'nas:embeddings' | "
            "grep -qF 'ip saddr 192.168.66.4 tcp dport 5361 accept'"
        )
        nas.succeed("nft list ruleset | grep -qF 'nas:smb'")
        nas.succeed("nft list ruleset | grep -qF 'nas:postgres'")
        nas.succeed("nft list ruleset | grep -qF 'nas:k3s-api'")

    with subtest("2. missing dataset failure safety: no boot-disk init, SSH stays up"):
        for mp in ["postgres", "sulion", "observability", "shares", "k3s"]:
            nas.fail(f"mountpoint -q /mnt/data/{mp}")
        for svc in [
            "postgresql.service",
            "samba-smbd.service",
            "influxdb2.service",
            "victoriametrics.service",
            "loki.service",
            "tempo.service",
            "alloy.service",
            "k3s.service",
        ]:
            nas.fail(f"systemctl is-active {svc}")
        nas.fail("test -e /mnt/data/postgres/18/PG_VERSION")
        nas.fail("test -e /mnt/data/observability/influxdb")
        nas.succeed("systemctl is-active sshd.service")

    with subtest("3. mount datasets and bring up core host daemons"):
        nas.succeed("""
          mkfs.ext4 -F -L nasdata /dev/vdb
          mkdir -p /mnt/data-backing
          mount -o acl /dev/vdb /mnt/data-backing
          mkdir -p /mnt/data-backing/{postgres,sulion,observability,shares,shares-music,shares-installers,shares-scratch,k3s,k3s-pvc}
          mkdir -p /mnt/data/{postgres,sulion,observability,shares,k3s}
          mount --bind /mnt/data-backing/postgres /mnt/data/postgres
          mount --bind /mnt/data-backing/sulion /mnt/data/sulion
          mount --bind /mnt/data-backing/observability /mnt/data/observability
          chown observability:observability /mnt/data/observability
          chmod 0755 /mnt/data/observability
          mount --bind /mnt/data-backing/shares /mnt/data/shares
          mkdir -p /mnt/data/shares/{music,installers,scratch}
          mount --bind /mnt/data-backing/shares-music /mnt/data/shares/music
          mount --bind /mnt/data-backing/shares-installers /mnt/data/shares/installers
          mount --bind /mnt/data-backing/shares-scratch /mnt/data/shares/scratch
          chown -R share:share /mnt/data/shares/{music,installers,scratch}
          chmod 2775 /mnt/data/shares/{music,installers,scratch}
        """)
        nas.succeed(
            "systemctl start samba-smbd.service victoriametrics.service "
            "vmagent.service vmalert.service alertmanager.service"
        )
        for svc in [
            "samba-smbd.service",
            "victoriametrics.service",
            "vmagent.service",
            "vmalert.service",
            "alertmanager.service",
            "nas-alert-ses-bridge.service",
            "nas-console-api.service",
            "nginx.service",
        ]:
            nas.wait_for_unit(svc)

    with subtest("4. Nginx TLS & mTLS (:8440) client-cert boundaries"):
        nas.wait_until_succeeds("curl -skf https://192.168.66.3/healthz | grep -qxF 'ok'", timeout=30)
        nas.succeed("runuser -u nginx -- test -r /var/lib/ahara-nas-tls/wildcard.crt")
        nas.succeed("runuser -u nginx -- test -r /var/lib/ahara-nas-tls/wildcard.key")
        nas.succeed("runuser -u nginx -- test -r /var/lib/ahara-identity/authority.pem")
        nas.fail("systemctl list-units --all | grep -q acme")

        nas.fail("curl -sf --max-time 3 http://192.168.66.3:9702/api/health")

        code = nas.succeed(
            "curl -sk --max-time 5 -o /dev/null -w '%{http_code}' https://192.168.66.3:8440/api/health"
        ).strip()
        assert code == "400", f"expected 400 without client cert, got {code}"

        code = nas.succeed(
            "curl -sk --max-time 5 --cert /tmp/wrong-client.crt --key /tmp/wrong-client.key "
            "-o /dev/null -w '%{http_code}' https://192.168.66.3:8440/api/health"
        ).strip()
        assert code == "403", f"expected 403 for wrong CN, got {code}"

        health = nas.succeed(
            "curl -skf --max-time 15 --cert /tmp/trust-client.crt --key /tmp/trust-client.key "
            "https://192.168.66.3:8440/api/health"
        )
        assert '"ok": true' in health, health
        body = nas.succeed(
            "curl -skf --max-time 30 --cert /tmp/trust-client.crt --key /tmp/trust-client.key "
            "https://192.168.66.3:8440/api/overview"
        )
        assert '"boot_disk"' in body, body

    with subtest("5. bare-metal textfile metrics & Alertmanager -> SES bridge pipeline"):
        nas.succeed("systemctl start nas-textfile-metrics.service")
        nas.succeed("grep -q '^nas_update_quarantined ' /var/lib/node-exporter/textfile/nas_custom.prom")
        nas.succeed("grep -q '^nas_service_memory_current_bytes{' /var/lib/node-exporter/textfile/nas_custom.prom")
        nas.succeed("grep -q '^nas_cert_expiry_timestamp_seconds{' /var/lib/node-exporter/textfile/nas_custom.prom")

        nas.wait_until_succeeds("curl -sf http://127.0.0.1:9093/-/healthy", timeout=30)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:9094/healthz", timeout=30)
        nas.succeed("nas-alert-push VmTestAlert warning 'VM alert test' 'Verifying pipeline' test")
        nas.wait_until_succeeds(
            "curl -sf http://127.0.0.1:9093/api/v2/alerts | grep -q 'VmTestAlert'",
            timeout=15,
        )
        nas.succeed("""
          curl -sf -X POST http://127.0.0.1:9094/webhook \
            -H 'Content-Type: application/json' \
            -d '{"status":"firing","commonLabels":{"alertname":"VmTestAlert","severity":"warning","host":"nas"},"alerts":[{"labels":{"alertname":"VmTestAlert","severity":"warning","component":"test","host":"nas"},"annotations":{"summary":"VM alert test","description":"Verifying pipeline"}}]}' \
            | grep -qxF 'sent'
        """)
        nas.succeed("journalctl -u nas-alert-ses-bridge --no-pager | grep -q 'VmTestAlert'")

    with subtest("6. unified restic backup runner, telemetry, /api/backups & /api/network"):
        nas.succeed("mkdir -p /mnt/data/observability/loki /tmp/test-restic-repo")
        nas.succeed("printf 'sample loki chunk\n' > /mnt/data/observability/loki/chunk-1")
        nas.succeed("printf 'test-restic-pw-123456\n' > /tmp/restic.pw && chmod 600 /tmp/restic.pw")
        nas.succeed(
            "RESTIC_REPOSITORY=/tmp/test-restic-repo RESTIC_PASSWORD_FILE=/tmp/restic.pw "
            "nas-backup run ops-meta"
        )
        nas.succeed(
            "RESTIC_REPOSITORY=/tmp/test-restic-repo RESTIC_PASSWORD_FILE=/tmp/restic.pw "
            "nas-backup run obs-loki"
        )
        nas.succeed(
            "RESTIC_REPOSITORY=/tmp/test-restic-repo RESTIC_PASSWORD_FILE=/tmp/restic.pw "
            "nas-backup forget"
        )
        nas.succeed("nas-backup status | grep -q '\"target\": \"obs-loki\"'")
        nas.succeed("systemctl start nas-textfile-metrics.service")
        nas.succeed(
            "grep -q '^nas_backup_last_success_timestamp_seconds{target=\"obs-loki\"}' "
            "/var/lib/node-exporter/textfile/nas_custom.prom"
        )
        backups_body = nas.succeed(
            "curl -skf --max-time 15 --cert /tmp/trust-client.crt --key /tmp/trust-client.key "
            "https://192.168.66.3:8440/api/backups"
        )
        assert '"obs-loki"' in backups_body and '"sulion"' in backups_body, backups_body
        net_body = nas.succeed(
            "curl -skf --max-time 15 --cert /tmp/trust-client.crt --key /tmp/trust-client.key "
            "https://192.168.66.3:8440/api/network"
        )
        assert '"wireguard"' in net_body and '"suricata"' in net_body, net_body
  '';
}
