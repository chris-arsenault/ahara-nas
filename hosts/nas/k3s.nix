# Single-node K3s workload runtime with:
#   - Non-overlapping pod/service CIDRs (10.244.0.0/16 & 10.245.0.0/16 so AWS
#     VPC 10.42.20.0/23 over WireGuard is never hijacked)
#   - Traefik disabled (native NixOS Nginx owns *.local.ahara.io)
#   - --tls-san including 127.0.0.1 for AWS SSM port-forwarding from CI
#   - Declarative namespaces (sulion + 9 app namespaces)
#   - PriorityClasses protecting sulion above batch/lower-priority apps
#   - Standard read-only ClusterRole + ServiceAccount for sulion-enclave agents
#     (pods, pods/log, events, workloads — ZERO secrets, exec, or writes)
#   - Mount-dependency guard on /mnt/data/k3s (data-dir + PVC storage on RAID10,
#     never on the boot SSD) and ordering after PostgreSQL 18
{
  site,
  pkgs,
  ...
}:
let
  n = site.network;
  k = site.k3s;
  yaml = pkgs.formats.yaml { };

  k3sManifests = {
    "ahara-namespaces.yaml" = yaml.generate "ahara-namespaces.yaml" {
      apiVersion = "v1";
      kind = "List";
      items = map (ns: {
        apiVersion = "v1";
        kind = "Namespace";
        metadata = {
          name = ns;
          labels = {
            "app.kubernetes.io/managed-by" = "ahara-nas";
            "ahara.io/lane" = if ns == "sulion" then "control-plane" else "app";
          };
        };
      }) k.namespaces;
    };

    "ahara-priority-classes.yaml" = yaml.generate "ahara-priority-classes.yaml" {
      apiVersion = "v1";
      kind = "List";
      items = [
        {
          apiVersion = "scheduling.k8s.io/v1";
          kind = "PriorityClass";
          metadata.name = "sulion-critical";
          value = 1000000;
          globalDefault = false;
          description = "Primary control-plane workloads (sulion) protected above ordinary apps.";
        }
        {
          apiVersion = "scheduling.k8s.io/v1";
          kind = "PriorityClass";
          metadata.name = "apps-standard";
          value = 100000;
          globalDefault = true;
          description = "Default priority for hosted personal applications.";
        }
        {
          apiVersion = "scheduling.k8s.io/v1";
          kind = "PriorityClass";
          metadata.name = "apps-batch";
          value = 10000;
          globalDefault = false;
          description = "Lower-priority compute/batch workloads (e.g. antropy, embeddings).";
        }
      ];
    };

    "ahara-agent-readonly.yaml" = yaml.generate "ahara-agent-readonly.yaml" {
      apiVersion = "v1";
      kind = "List";
      items = [
        {
          apiVersion = "v1";
          kind = "ServiceAccount";
          metadata = {
            name = "sulion-agent-reader";
            namespace = "kube-system";
          };
        }
        {
          apiVersion = "v1";
          kind = "Secret";
          metadata = {
            name = "sulion-agent-reader-token";
            namespace = "kube-system";
            annotations."kubernetes.io/service-account.name" = "sulion-agent-reader";
          };
          type = "kubernetes.io/service-account-token";
        }
        {
          apiVersion = "rbac.authorization.k8s.io/v1";
          kind = "ClusterRole";
          metadata.name = "ahara-agent-readonly";
          rules = [
            {
              apiGroups = [ "" ];
              resources = [
                "pods"
                "pods/log"
                "pods/status"
                "events"
                "services"
                "endpoints"
                "nodes"
                "namespaces"
                "persistentvolumes"
                "persistentvolumeclaims"
              ];
              verbs = [
                "get"
                "list"
                "watch"
              ];
            }
            {
              apiGroups = [ "apps" ];
              resources = [
                "deployments"
                "replicasets"
                "statefulsets"
                "daemonsets"
              ];
              verbs = [
                "get"
                "list"
                "watch"
              ];
            }
            {
              apiGroups = [ "batch" ];
              resources = [
                "jobs"
                "cronjobs"
              ];
              verbs = [
                "get"
                "list"
                "watch"
              ];
            }
          ];
        }
        {
          apiVersion = "rbac.authorization.k8s.io/v1";
          kind = "ClusterRoleBinding";
          metadata.name = "ahara-agent-readonly";
          roleRef = {
            apiGroup = "rbac.authorization.k8s.io";
            kind = "ClusterRole";
            name = "ahara-agent-readonly";
          };
          subjects = [
            {
              kind = "ServiceAccount";
              name = "sulion-agent-reader";
              namespace = "kube-system";
            }
          ];
        }
      ];
    };
  };

  syncManifests = pkgs.writeShellApplication {
    name = "nas-k3s-sync-manifests";
    runtimeInputs = with pkgs; [
      coreutils
      util-linux
    ];
    text = ''
      set -euo pipefail
      mountpoint -q ${site.storage.mounts.k3s}
      dir="${site.storage.mounts.k3s}/server/manifests"
      install -d -m 0700 "$dir"
      ${pkgs.lib.concatStringsSep "\n" (
        pkgs.lib.mapAttrsToList (name: src: ''ln -sfn "${src}" "$dir/${name}"'') k3sManifests
      )}
    '';
  };

  renderAgentKubeconfig = pkgs.writeShellApplication {
    name = "nas-render-agent-kubeconfig";
    runtimeInputs = with pkgs; [
      coreutils
      kubectl
    ];
    text = ''
      set -euo pipefail
      export KUBECONFIG=/etc/rancher/k3s/k3s.yaml

      ca_b64=$(kubectl get secret -n kube-system sulion-agent-reader-token \
        -o jsonpath='{.data.ca\.crt}')
      token=$(kubectl get secret -n kube-system sulion-agent-reader-token \
        -o jsonpath='{.data.token}' | base64 -d)

      if [ -z "$ca_b64" ] || [ -z "$token" ]; then
        echo "error: sulion-agent-reader-token secret not populated yet" >&2
        exit 1
      fi

      cat <<EOF
      apiVersion: v1
      kind: Config
      clusters:
        - name: ahara-nas
          cluster:
            server: https://${n.address}:${toString k.apiPort}
            certificate-authority-data: ''${ca_b64}
      contexts:
        - name: ahara-nas-readonly
          context:
            cluster: ahara-nas
            user: sulion-agent-reader
            namespace: sulion
      current-context: ahara-nas-readonly
      users:
        - name: sulion-agent-reader
          user:
            token: ''${token}
      EOF
    '';
  };
in
{
  environment.systemPackages = [ renderAgentKubeconfig ];

  services.k3s = {
    enable = true;
    role = "server";
    extraFlags = [
      "--disable=traefik"
      "--data-dir=${site.storage.mounts.k3s}"
      "--default-local-storage-path=${site.storage.mounts.k3sPvc}"
      "--cluster-cidr=${k.clusterCidr}"
      "--service-cidr=${k.serviceCidr}"
      "--cluster-dns=${k.clusterDns}"
      "--node-ip=${n.address}"
      "--tls-san=${n.address}"
      "--tls-san=127.0.0.1"
      "--tls-san=${k.hostName}"
      "--https-listen-port=${toString k.apiPort}"
      "--write-kubeconfig-mode=0640"
    ];
  };

  # K3s starts only when every dataset it and its pods mount is mounted, and
  # after ZFS convergence and native PG 18. Manifests are linked in ExecStartPre
  # directly under --data-dir rather than services.k3s.manifests (which hardcodes
  # /var/lib/rancher/k3s/server/manifests via systemd-tmpfiles).
  systemd.services.k3s = {
    after = [
      "zfs-mount.service"
      "zfs-ensure-datasets.service"
      "postgresql.service"
    ];
    wants = [ "postgresql.service" ];
    unitConfig = {
      ConditionPathIsMountPoint = [
        site.storage.mounts.k3s
        site.storage.mounts.k3sPvc
        site.storage.mounts.sulion
        site.storage.mounts.observability
        site.samba.shares.music.path
      ];
    };
    serviceConfig.ExecStartPre = "${syncManifests}/bin/nas-k3s-sync-manifests";
  };
}
