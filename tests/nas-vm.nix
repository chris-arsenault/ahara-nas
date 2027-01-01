# Single-node TCG integration test for ahara-nas.
# Deliberately one node (like ahara-trust): booting a second VM doubles every
# push's cost without adding signal. Pure eval/unit checks (unit-wiring,
# smartd.conf, console-api-tests, nas-update-tests) run before this VM boots.
#
# Proves real runtime security and operational contracts:
#   1. MAC -> lan0 rename and source-pinned nftables firewall
#   2. Missing-dataset boot failure safety (no boot-disk init; SSH stays up)
#   3. Dataset mount & native PG 18 / Samba / observability / K3s bring-up
#   4. Nginx TLS & mTLS (:8440) client-cert boundaries (no-cert / wrong-CN / trust-CN)
#   5. nas-backup fail-closed on missing recipients + real age encrypt/decrypt round-trip
#   6. Bare-metal textfile metrics + Alertmanager -> SES bridge webhook pipeline
#   7. K3s hot manifest sync & read-only agent RBAC boundaries
#   8. nas-health-check passing directly and under shell-less systemd-run
{ pkgs }:
let
  sitelib = import ../lib/site-assertions.nix;
  baseTopology = removeAttrs (builtins.fromJSON (builtins.readFile ../hosts/nas/topology.json)) [
    "_comment"
  ];
  baseMachine = removeAttrs (builtins.fromJSON (builtins.readFile ../hosts/nas/machine-values.json)) [
    "_comment"
  ];

  testMachine = baseMachine // {
    interfaceMac = "52:54:00:12:01:01";
    hostId = "66031234";
  };
  machineStore = pkgs.writeText "nas-machine-values.json" (builtins.toJSON testMachine);
  testSite = sitelib.assertValid (
    import ../hosts/nas/site.nix {
      topology = baseTopology;
      machineValues = testMachine;
    }
  );
in
pkgs.testers.runNixOSTest {
  name = "nas-vm";
  requiredFeatures.kvm = false;
  globalTimeout = 1800;

  node.specialArgs = {
    site = testSite;
    sitelib = sitelib;
  };

  nodes.nas =
    { lib, ... }:
    {
      imports = [
        ../hosts/nas/network.nix
        ../hosts/nas/storage.nix
        ../hosts/nas/hardening.nix
        ../hosts/nas/tls.nix
        ../hosts/nas/samba.nix
        ../hosts/nas/postgres.nix
        ../hosts/nas/k3s.nix
        ../hosts/nas/observability.nix
        ../hosts/nas/backup.nix
        ../hosts/nas/console-api.nix
        ../hosts/nas/deployment.nix
      ];

      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 4096;
      virtualisation.cores = 2;
      virtualisation.diskSize = 4096;
      virtualisation.emptyDiskImages = [ 2048 ];

      networking.hostName = "nas-test";
      networking.hostId = testSite.host.hostId;
      system.stateVersion = "26.05";

      environment.systemPackages = with pkgs; [
        age
        curl
        e2fsprogs
        jq
        kubectl
        openssl
        postgresql_18
        util-linux
      ];

      systemd.tmpfiles.rules = [
        "C /var/lib/ahara-nas/machine-values.json 0644 root root - ${machineStore}"
      ];

      # Stand-in for ahara-trust distributed wildcard certificate + private CA
      # plus two CA-signed client certs (authorized trust vs. unauthorized gateway)
      # to test real mTLS enforcement on :8440.
      systemd.services.test-certificate = {
        description = "Supply wildcard TLS cert, pinned CA, and test mTLS client certs";
        wantedBy = [ "multi-user.target" ];
        before = [ "nginx.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
        };
        path = [
          pkgs.coreutils
          pkgs.openssl
        ];
        script = ''
          mkdir -p "$(dirname ${testSite.tls.certificate})" "${testSite.identity.dir}"
          chmod 0755 "${testSite.identity.dir}"
          openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
            -subj "/CN=*.${testSite.tls.internalDomain}" \
            -addext "subjectAltName=DNS:*.${testSite.tls.internalDomain},IP:${testSite.network.address}" \
            -keyout ${testSite.tls.certificateKey} -out ${testSite.tls.certificate}
          chown root:nginx ${testSite.tls.certificateKey}
          chmod 640 ${testSite.tls.certificateKey}
          chmod 644 ${testSite.tls.certificate}

          # Private CA for mTLS console-api (:8440)
          openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
            -subj "/CN=ahara-test-ca" \
            -keyout ${testSite.identity.dir}/test-ca.key -out ${testSite.identity.authority}
          chmod 644 ${testSite.identity.authority}

          # Authorized client cert: CN=spiffe://ahara/appliance/trust
          openssl req -new -newkey rsa:2048 -nodes \
            -subj "/CN=spiffe://ahara/appliance/trust" \
            -keyout /tmp/trust-client.key -out /tmp/trust-client.csr
          openssl x509 -req -in /tmp/trust-client.csr \
            -CA ${testSite.identity.authority} -CAkey ${testSite.identity.dir}/test-ca.key \
            -CAcreateserial -out /tmp/trust-client.crt -days 1 -sha256

          # Unauthorized CA-signed client cert: CN=spiffe://ahara/appliance/gateway
          openssl req -new -newkey rsa:2048 -nodes \
            -subj "/CN=spiffe://ahara/appliance/gateway" \
            -keyout /tmp/wrong-client.key -out /tmp/wrong-client.csr
          openssl x509 -req -in /tmp/wrong-client.csr \
            -CA ${testSite.identity.authority} -CAkey ${testSite.identity.dir}/test-ca.key \
            -CAcreateserial -out /tmp/wrong-client.crt -days 1 -sha256
        '';
      };

      # Disable ZFS pool import, smartd (validated in unit-wiring), and offline
      # release polling (tested in nas-update-tests) inside the VM.
      services.smartd.enable = lib.mkForce false;
      services.zfs.autoScrub.enable = lib.mkForce false;
      services.zfs.autoSnapshot.enable = lib.mkForce false;
      services.zfs.trim.enable = lib.mkForce false;
      systemd.timers.nas-update.enable = lib.mkForce false;
      systemd.services.postgresql.serviceConfig.TimeoutStartSec = lib.mkForce "300s";
      services.postgresql.settings = {
        shared_buffers = "128MB";
        effective_cache_size = "512MB";
        maintenance_work_mem = "64MB";
        work_mem = "8MB";
      };
      systemd.network.wait-online.enable = lib.mkForce false;
      boot.consoleLogLevel = lib.mkForce 3;
      boot.kernelParams = [ "quiet" ];
    };

  testScript = ''
        start_all()
        nas.wait_for_unit("multi-user.target")

        with subtest("1. interface renamed by MAC and firewall source-pinned"):
            nas.wait_until_succeeds("ip link show lan0")
            nas.wait_until_succeeds("ip -4 addr show lan0 | grep -qF 'inet 192.168.66.3/24'")
            nas.succeed("ip route show default | grep -q 'via 192.168.66.1'")
            # Bind gateway IP on lo so nas-health-check ping succeeds without a 2nd VM.
            nas.succeed("ip addr add 192.168.66.1/32 dev lo")
            nas.succeed(
                "nft list ruleset | grep -F 'nas:ssh-admin' | "
                "grep -qF 'ip saddr 192.168.67.2 tcp dport 22'"
            )
            nas.succeed(
                "nft list ruleset | grep -F 'nas:console-api' | "
                "grep -qF 'ip saddr 192.168.67.2 tcp dport 8440'"
            )
            nas.fail(
                "nft list ruleset | grep -F 'nas:ssh-admin' | grep -qF '192.168.65.0/24'"
            )
            nas.succeed(
                "nft list ruleset | grep -F 'nas:sulion-node' | "
                "grep -qF 'ip saddr 192.168.66.4 tcp dport 30081'"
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

        with subtest("3. mount datasets and bring up PG 18, Samba, Observability, Nginx, and K3s"):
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
              mount --bind /mnt/data-backing/k3s /mnt/data/k3s
              mkdir -p /mnt/data/k3s/pvc
              mount --bind /mnt/data-backing/k3s-pvc /mnt/data/k3s/pvc
              chown -R share:share /mnt/data/shares/{music,installers,scratch}
              chmod 2775 /mnt/data/shares/{music,installers,scratch}
            """)
            # Start PostgreSQL 18 first so initdb does not contend with other units under TCG.
            nas.succeed("systemctl start postgresql.service")
            nas.wait_for_unit("postgresql.service")
            nas.wait_until_succeeds("pg_isready -h 127.0.0.1 -p 5432")
            ver = nas.succeed("su - postgres -c \"psql -Atq -c 'SHOW server_version_num;'\"").strip()
            assert int(ver) >= 180000, f"expected PG 18+, got {ver}"

            nas.succeed(
                "systemctl start samba-smbd.service "
                "influxdb2.service victoriametrics.service vmagent.service vmalert.service "
                "alertmanager.service loki.service tempo.service alloy.service "
                "prometheus-postgres-exporter.service k3s.service"
            )
            for svc in [
                "samba-smbd.service",
                "influxdb2.service",
                "victoriametrics.service",
                "vmagent.service",
                "vmalert.service",
                "alertmanager.service",
                "nas-alert-ses-bridge.service",
                "nas-console-api.service",
                "loki.service",
                "tempo.service",
                "alloy.service",
                "nginx.service",
                "k3s.service",
            ]:
                nas.wait_for_unit(svc)

        with subtest("4. Nginx TLS & mTLS (:8440) client-cert boundaries"):
            nas.wait_until_succeeds("curl -skf https://192.168.66.3/healthz | grep -qxF 'ok'", timeout=30)
            nas.succeed("runuser -u nginx -- test -r /var/lib/ahara-nas-tls/wildcard.crt")
            nas.succeed("runuser -u nginx -- test -r /var/lib/ahara-nas-tls/wildcard.key")
            nas.succeed("runuser -u nginx -- test -r /var/lib/ahara-identity/authority.pem")
            nas.fail("systemctl list-units --all | grep -q acme")

            # Console API backend must be loopback-only (never reachable on LAN IP)
            nas.fail("curl -sf --max-time 3 http://192.168.66.3:9702/api/health")

            # No client certificate -> 400
            code = nas.succeed(
                "curl -sk --max-time 5 -o /dev/null -w '%{http_code}' https://192.168.66.3:8440/api/health"
            ).strip()
            assert code == "400", f"expected 400 without client cert, got {code}"

            # CA-signed client cert with wrong CN -> 403
            code = nas.succeed(
                "curl -sk --max-time 5 --cert /tmp/wrong-client.crt --key /tmp/wrong-client.key "
                "-o /dev/null -w '%{http_code}' https://192.168.66.3:8440/api/health"
            ).strip()
            assert code == "403", f"expected 403 for wrong CN, got {code}"

            # Authorized trust client cert -> 200 on health & overview
            body = nas.succeed(
                "curl -skf --max-time 10 --cert /tmp/trust-client.crt --key /tmp/trust-client.key "
                "https://192.168.66.3:8440/api/overview"
            )
            assert '"boot_disk"' in body, body

        with subtest("5. nas-backup fail-closed on missing recipients + real age encrypt/decrypt round-trip"):
            # Must refuse unencrypted backup when recipients file is absent (exit 2)
            status, _ = nas.execute("nas-backup 2>&1")
            assert status == 2, f"expected exit 2 without recipients file, got {status}"
            nas.succeed("grep -qxF 'nas_backup_last_exit_code 2' /var/lib/node-exporter/textfile/backup.prom")

            # Install ONLY the public age recipient + stub aws upload and run full PG 18 + master.key backup
            nas.succeed("""
              set -euo pipefail
              printf 'test-sulion-master-key-secret\n' > /mnt/data/sulion/master.key
              chmod 600 /mnt/data/sulion/master.key
              age-keygen -o /tmp/test-age.key 2>/tmp/test-age.pub.err
              grep '^# public key:' /tmp/test-age.key | awk '{print $4}' > /var/lib/ahara-nas/backup-age-recipients.txt
              mkdir -p /tmp/s3-out
              cat > /tmp/fake-aws <<'EOF'
    #!/usr/bin/env bash
    set -euo pipefail
    # aws s3 cp <src> <s3://...> ...
    cp "$3" "/tmp/s3-out/$(basename "$3")"
    EOF
              chmod +x /tmp/fake-aws
              NAS_BACKUP_AWS_BIN=/tmp/fake-aws nas-backup
            """)
            nas.succeed("grep -qxF 'nas_backup_last_exit_code 0' /var/lib/node-exporter/textfile/backup.prom")
            nas.succeed("jq -e '.status == \"ok\" and .exit_code == 0 and .size_bytes > 0' /var/lib/ahara-nas/last-backup.json")
            # Verify ciphertext header and real decryption round-trip with off-host key
            listing = nas.succeed("""
              set -euo pipefail
              archive=$(ls /tmp/s3-out/nas-backup-*.tar.gz.age | head -n 1)
              head -c 22 "$archive" | grep -q 'age-encryption.org/v1'
              age -d -i /tmp/test-age.key "$archive" | tar -tzf -
            """)
            assert "./postgres/globals.sql" in listing, listing
            assert "./postgres/postgres.dump" in listing, listing
            assert "./state/sulion-master.key" in listing, listing

        with subtest("6. bare-metal textfile metrics & Alertmanager -> SES bridge pipeline"):
            nas.succeed("systemctl start nas-textfile-metrics.service")
            nas.succeed("grep -q '^nas_update_quarantined ' /var/lib/node-exporter/textfile/nas_custom.prom")
            nas.succeed("grep -q '^nas_timer_last_exit_code{' /var/lib/node-exporter/textfile/nas_custom.prom")

            nas.wait_until_succeeds("curl -sf http://127.0.0.1:9093/-/healthy", timeout=30)
            nas.wait_until_succeeds("curl -sf http://127.0.0.1:9094/healthz", timeout=30)
            nas.succeed("nas-alert-push VmTestAlert warning 'VM alert test' 'Verifying pipeline' test")
            nas.wait_until_succeeds(
                "curl -sf http://127.0.0.1:9093/api/v2/alerts | grep -q 'VmTestAlert'",
                timeout=15,
            )
            # Exercise the SES bridge webhook formatter directly (identity.crt absent -> logs cleanly & returns 200)
            nas.succeed("""
              curl -sf -X POST http://127.0.0.1:9094/webhook \
                -H 'Content-Type: application/json' \
                -d '{"status":"firing","commonLabels":{"alertname":"VmTestAlert","severity":"warning","host":"nas"},"alerts":[{"labels":{"alertname":"VmTestAlert","severity":"warning","component":"test","host":"nas"},"annotations":{"summary":"VM alert test","description":"Verifying pipeline"}}]}' \
                | grep -qxF 'sent'
            """)
            nas.succeed("journalctl -u nas-alert-ses-bridge --no-pager | grep -q 'VmTestAlert'")

        with subtest("7. K3s hot manifest sync & read-only agent RBAC boundaries"):
            nas.succeed("test -L /mnt/data/k3s/server/manifests/ahara-priority-classes.yaml")
            nas.succeed("test -L /mnt/data/k3s/server/manifests/ahara-agent-readonly.yaml")
            nas.succeed("test -L /mnt/data/k3s/server/manifests/ahara-metrics-reader.yaml")
            nas.wait_until_succeeds(
                "KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get --raw=/readyz | grep -qxF ok",
                timeout=180,
            )
            nas.wait_until_succeeds(
                "KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get priorityclass sulion-critical -o jsonpath='{.value}' | grep -qxF 1000000",
                timeout=120,
            )
            nas.fail("KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get namespace airwave")
            nas.wait_until_succeeds("nas-render-agent-kubeconfig > /tmp/agent-kubeconfig", timeout=120)
            nas.succeed("kubectl --kubeconfig=/tmp/agent-kubeconfig get namespaces | grep -q kube-system")
            nas.succeed("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i get pods --all-namespaces | grep -qxF yes")
            nas.succeed("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i get pods/log --all-namespaces | grep -qxF yes")
            nas.succeed("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i list events --all-namespaces | grep -qxF yes")
            # Must NOT have secret read, exec, or write access
            nas.fail("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i get secrets --all-namespaces")
            nas.fail("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i create pods/exec --all-namespaces")
            nas.fail("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i delete pods --all-namespaces")

        with subtest("8. nas-health-check passes directly and under shell-less systemd-run"):
            out = nas.succeed("nas-health-check")
            assert "health: all checks ok" in out, out
            out = nas.succeed(
                "systemd-run --collect --wait --pipe /run/current-system/sw/bin/nas-health-check"
            )
            assert "health: all checks ok" in out, out
  '';
}
