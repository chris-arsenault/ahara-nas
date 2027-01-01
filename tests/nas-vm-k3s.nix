# Full stateful stack & K3s VM suite:
# Proves PostgreSQL 18, InfluxDB/Loki/Tempo/Alloy, K3s hot manifest sync,
# read-only agent RBAC boundaries, and full nas-health-check (direct + systemd-run).
{ pkgs }:
let
  base = import ./nas-vm-base.nix { inherit pkgs; };
in
base.mkNasVm {
  name = "nas-vm-k3s";
  memorySize = 4096;
  testScript = ''
    start_all()
    nas.wait_for_unit("multi-user.target")
    nas.wait_for_unit("test-certificate.service")
    nas.wait_until_succeeds("ip -4 addr show lan0 | grep -qF 'inet 192.168.66.3/24'")
    # Bind gateway IP on lo so nas-health-check ping succeeds on a single VM.
    nas.succeed("ip addr add 192.168.66.1/32 dev lo")

    with subtest("1. mount datasets and bring up PG 18, observability engines, and K3s"):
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

    with subtest("2. K3s hot manifest sync & read-only agent RBAC boundaries"):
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
        nas.fail("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i get secrets --all-namespaces")
        nas.fail("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i create pods/exec --all-namespaces")
        nas.fail("kubectl --kubeconfig=/tmp/agent-kubeconfig auth can-i delete pods --all-namespaces")

    with subtest("3. nas-health-check passes directly and under shell-less systemd-run"):
        out = nas.succeed("nas-health-check")
        assert "health: all checks ok" in out, out
        out = nas.succeed(
            "systemd-run --collect --wait --pipe /run/current-system/sw/bin/nas-health-check"
        )
        assert "health: all checks ok" in out, out
  '';
}
