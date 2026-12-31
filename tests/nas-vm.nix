# Two-VM TCG integration test for ahara-nas.
# Proves:
#   1. MAC -> lan0 rename, IP addressing, and source-pinned nftables firewall
#   2. Missing-dataset boot failure safety: postgresql, samba-smbd, and k3s
#      refuse to start and NEVER initialize data on the boot disk while sshd
#      stays available for recovery
#   3. Native PostgreSQL 18 with pg_trgm and pgvector on the mounted dataset
#   4. SMB3 Samba with authorized (chris rw) vs. restricted (media ro) accounts,
#      POSIX ACL inheritance, DOS xattrs, and guest refusal
#   5. Native Nginx serving *.local.ahara.io TLS using the distributed cert
#   6. Single-node K3s with non-overlapping CIDRs, sulion namespace,
#      PriorityClasses, and standard read-only RBAC kubeconfig exercised from
#      peer (192.168.66.4 acting as sulion-enclave)
#   7. nas-health-check passing directly and under shell-less systemd-run
#
# QEMU test NIC MACs are 52:54:00:12:<vlan>:<machine>; nodes are numbered
# alphabetically: nas=01, peer=02 on vlan 1.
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
        acl
        attr
        curl
        e2fsprogs
        kubectl
        postgresql_18
        samba4Full
        util-linux
      ];

      systemd.tmpfiles.rules = [
        "C /var/lib/ahara-nas/machine-values.json 0644 root root - ${machineStore}"
      ];

      # Stand-in for ahara-trust distributed wildcard certificate + private CA.
      systemd.services.test-certificate = {
        description = "Supply wildcard TLS certificate and private CA normally fetched from ahara-trust";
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
          openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
            -subj "/CN=*.${testSite.tls.internalDomain}" \
            -addext "subjectAltName=DNS:*.${testSite.tls.internalDomain},IP:${testSite.network.address}" \
            -keyout ${testSite.tls.certificateKey} -out ${testSite.tls.certificate}
          chown root:nginx ${testSite.tls.certificateKey}
          chmod 640 ${testSite.tls.certificateKey}
          chmod 644 ${testSite.tls.certificate}
          # Stand-in private CA for mTLS console-api (:8440).
          openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
            -subj "/CN=ahara-test-ca" \
            -keyout ${testSite.identity.dir}/test-ca.key -out ${testSite.identity.authority}
          chmod 644 ${testSite.identity.authority}
        '';
      };

      # Disable ZFS pool import, smartd, and offline release polling in VM.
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

  nodes.peer =
    { ... }:
    {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 1024;
      networking.hostName = "peer";
      system.stateVersion = "26.05";
      networking.firewall.enable = false;
      networking.useDHCP = false;
      networking.interfaces.eth1.ipv4.addresses = [
        # Gateway (192.168.66.1)
        {
          address = "192.168.66.1";
          prefixLength = 24;
        }
        # Sulion enclave / devbox (192.168.66.4)
        {
          address = "192.168.66.4";
          prefixLength = 24;
        }
        # Home LAN client (192.168.65.10) — on-link in VM test
        {
          address = "192.168.65.10";
          prefixLength = 24;
        }
      ];
      environment.systemPackages = with pkgs; [
        curl
        kubectl
        samba4Full
      ];
    };

  testScript = ''
    start_all()
    nas.wait_for_unit("multi-user.target")
    peer.wait_for_unit("multi-user.target")

    with subtest("1. interface renamed by MAC and firewall pinned"):
        nas.wait_until_succeeds("ip link show lan0")
        nas.wait_until_succeeds("ip -4 addr show lan0 | grep -qF 'inet 192.168.66.3/24'")
        nas.succeed("ip route show default | grep -q 'via 192.168.66.1'")
        nas.succeed(
            "nft list ruleset | grep -F 'nas:ssh-admin' | "
            "grep -qF 'ip saddr 192.168.67.2 tcp dport 22'"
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
        # None of /mnt/data/{postgres,sulion,observability,shares,k3s} are mounted yet.
        nas.fail("mountpoint -q /mnt/data/postgres")
        nas.fail("mountpoint -q /mnt/data/sulion")
        nas.fail("mountpoint -q /mnt/data/observability")
        nas.fail("mountpoint -q /mnt/data/shares")
        nas.fail("mountpoint -q /mnt/data/k3s")
        # Dependent services MUST NOT start.
        nas.fail("systemctl is-active postgresql.service")
        nas.fail("systemctl is-active samba-smbd.service")
        nas.fail("systemctl is-active influxdb2.service")
        nas.fail("systemctl is-active victoriametrics.service")
        nas.fail("systemctl is-active loki.service")
        nas.fail("systemctl is-active tempo.service")
        nas.fail("systemctl is-active alloy.service")
        nas.fail("systemctl is-active k3s.service")
        # No database cluster may have been initialized onto the boot disk.
        nas.fail("test -e /mnt/data/postgres/18/PG_VERSION")
        nas.fail("test -e /mnt/data/observability/influxdb")
        # Recovery SSH MUST remain active.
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
          setfacl -m u:share:rwx,g:share:r-x,o::---,d:u:share:rwx,d:g:share:r-x,d:o::--- /mnt/data/shares/music
        """)
        # Start PostgreSQL 18 first so initdb does not contend with 10+ other
        # services under TCG emulation on CI runners.
        nas.succeed("systemctl start postgresql.service")
        nas.wait_for_unit("postgresql.service")
        nas.succeed(
            "systemctl start samba-smbd.service "
            "influxdb2.service victoriametrics.service vmagent.service vmalert.service "
            "alertmanager.service loki.service tempo.service alloy.service "
            "prometheus-postgres-exporter.service k3s.service"
        )
        nas.wait_for_unit("samba-smbd.service")
        nas.wait_for_unit("influxdb2.service")
        nas.wait_for_unit("victoriametrics.service")
        nas.wait_for_unit("vmagent.service")
        nas.wait_for_unit("vmalert.service")
        nas.wait_for_unit("alertmanager.service")
        nas.wait_for_unit("nas-alert-ses-bridge.service")
        nas.wait_for_unit("nas-console-api.service")
        nas.wait_for_unit("loki.service")
        nas.wait_for_unit("tempo.service")
        nas.wait_for_unit("alloy.service")
        nas.wait_for_unit("nginx.service")
        nas.wait_for_unit("k3s.service")

    with subtest("4. native PostgreSQL 18 with pg_trgm, pgvector, and PostGIS"):
        nas.wait_until_succeeds("pg_isready -h 127.0.0.1 -p 5432")
        ver = nas.succeed(
            "su - postgres -c \"psql -Atq -c 'SHOW server_version_num;'\""
        ).strip()
        assert int(ver) >= 180000, f"expected PG 18+, got {ver}"
        nas.succeed(
            "su - postgres -c \"psql -v ON_ERROR_STOP=1 -c 'CREATE DATABASE vmtest;'\""
        )
        nas.succeed(
            "su - postgres -c 'psql -d vmtest -v ON_ERROR_STOP=1' <<'SQL'\n"
            "CREATE EXTENSION pg_trgm;\n"
            "CREATE EXTENSION vector;\n"
            "CREATE EXTENSION postgis;\n"
            "SELECT PostGIS_Version();\n"
            "CREATE TABLE v (e vector(3));\n"
            "INSERT INTO v VALUES ('[1,2,3]');\n"
            "SELECT e <-> '[1,2,3]'::vector FROM v;\n"
            "SQL"
        )

    with subtest("5. SMB3 Samba passwordless guest + optional share login, ACLs, DOS xattrs"):
        nas.succeed("(printf 'sharepass\\nsharepass\\n') | smbpasswd -s -a share")
        # Passwordless guest from home LAN (192.168.65.10) can create, rename, read, delete on all 3 shares.
        peer.succeed("ip route replace 192.168.66.3/32 dev eth1 src 192.168.65.10")
        peer.succeed("printf 'hello-nas\\n' > /tmp/sample.txt")
        peer.succeed(
            "smbclient //192.168.66.3/music -N -m SMB3 "
            "-c 'put /tmp/sample.txt track.txt; rename track.txt track2.txt; get track2.txt /tmp/out.txt'"
        )
        peer.succeed("grep -qxF 'hello-nas' /tmp/out.txt")
        nas.succeed("getfattr -n user.DOSATTRIB /mnt/data/shares/music/track2.txt")
        nas.succeed("stat -c '%U:%G' /mnt/data/shares/music/track2.txt | grep -qxF 'share:share'")
        peer.succeed(
            "smbclient //192.168.66.3/installers -N -m SMB3 "
            "-c 'put /tmp/sample.txt setup.txt; del setup.txt'"
        )
        peer.succeed(
            "smbclient //192.168.66.3/scratch -N -m SMB3 "
            "-c 'put /tmp/sample.txt tmp.txt; del tmp.txt'"
        )
        # Authenticated share user ALSO works seamlessly (for fresh Win11 24H2 clients).
        peer.succeed(
            "smbclient //192.168.66.3/music -U share%sharepass -m SMB3 "
            "-c 'get track2.txt /tmp/auth-read.txt; del track2.txt'"
        )
        peer.succeed("grep -qxF 'hello-nas' /tmp/auth-read.txt")

    with subtest("6. native bare-metal observability engines on standard ports + Nginx TLS"):
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:18086/ping", timeout=30)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:8428/health", timeout=30)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:8429/health", timeout=30)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:8880/health", timeout=30)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:9093/-/healthy", timeout=30)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:9094/healthz", timeout=30)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:9702/api/health | grep -q '\"ok\": true'", timeout=30)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:9702/api/overview | grep -q 'boot_disk'", timeout=30)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:3100/ready", timeout=60)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:3200/ready", timeout=60)
        nas.wait_until_succeeds("curl -sf http://127.0.0.1:12345/-/ready", timeout=30)
        # Trusted clients can reach Loki (:3100) and VictoriaMetrics (:8428) directly.
        peer.succeed("curl -sf http://192.168.66.3:3100/ready")
        peer.succeed("curl -sf http://192.168.66.3:8428/health")
        peer.wait_until_succeeds(
            "curl -skf https://192.168.66.3/healthz | grep -qxF 'ok'",
            timeout=30,
        )
        nas.succeed("runuser -u nginx -- test -r /var/lib/ahara-nas-tls/wildcard.crt")
        nas.succeed("runuser -u nginx -- test -r /var/lib/ahara-nas-tls/wildcard.key")
        nas.fail("systemctl list-units --all | grep -q acme")

    with subtest("7. K3s cluster-scoped PriorityClasses and read-only agent RBAC (no hardcoded app namespaces)"):
        nas.wait_until_succeeds(
            "KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get --raw=/readyz | grep -qxF ok",
            timeout=180,
        )
        nas.wait_until_succeeds(
            "KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get priorityclass sulion-critical -o jsonpath='{.value}' | grep -qxF 1000000",
            timeout=120,
        )
        nas.fail("KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get namespace airwave")
        nas.wait_until_succeeds(
            "nas-render-agent-kubeconfig > /tmp/agent-kubeconfig",
            timeout=120,
        )
        kc = nas.succeed("cat /tmp/agent-kubeconfig")
        peer.succeed(f"cat <<'EOF' > /tmp/agent-kubeconfig\n{kc}\nEOF")
        # Exercise from 192.168.66.4 (sulion-enclave source IP).
        peer.succeed("ip route replace 192.168.66.3/32 dev eth1 src 192.168.66.4")
        peer.succeed("kubectl --kubeconfig=/tmp/agent-kubeconfig get namespaces | grep -q kube-system")
        peer.succeed("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i get pods --all-namespaces | grep -qxF yes")
        peer.succeed("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i get pods/log --all-namespaces | grep -qxF yes")
        peer.succeed("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i list events --all-namespaces | grep -qxF yes")
        # Must NOT have secret read, exec, or write access!
        peer.fail("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i get secrets --all-namespaces")
        peer.fail("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i create pods/exec --all-namespaces")
        peer.fail("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i delete pods --all-namespaces")

    with subtest("8. nas-health-check passes directly and under shell-less systemd-run"):
        out = nas.succeed("nas-health-check")
        assert "health: all checks ok" in out, out
        out = nas.succeed(
            "systemd-run --collect --wait --pipe /run/current-system/sw/bin/nas-health-check"
        )
        assert "health: all checks ok" in out, out
  '';
}
