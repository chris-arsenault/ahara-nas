# Single-node K3s workload runtime with:
#   - Non-overlapping pod/service CIDRs (10.244.0.0/16 & 10.245.0.0/16 so AWS
#     VPC 10.42.20.0/23 over WireGuard is never hijacked)
#   - Traefik disabled (native NixOS Nginx owns *.local.ahara.io)
#   - --tls-san including 127.0.0.1 for AWS SSM port-forwarding from CI
#   - Cluster-scoped platform primitives ONLY: PriorityClasses + read-only agent
#     RBAC (each workload repo's Terraform creates and owns its own namespace)
#   - Mount-dependency guards on every ZFS dataset K3s and its pods touch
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

    "ahara-metrics-reader.yaml" = yaml.generate "ahara-metrics-reader.yaml" {
      apiVersion = "v1";
      kind = "List";
      items = [
        {
          apiVersion = "v1";
          kind = "ServiceAccount";
          metadata = {
            name = "nas-metrics-reader";
            namespace = "kube-system";
          };
        }
        {
          apiVersion = "v1";
          kind = "Secret";
          metadata = {
            name = "nas-metrics-reader-token";
            namespace = "kube-system";
            annotations."kubernetes.io/service-account.name" = "nas-metrics-reader";
          };
          type = "kubernetes.io/service-account-token";
        }
        {
          apiVersion = "rbac.authorization.k8s.io/v1";
          kind = "ClusterRole";
          metadata.name = "ahara-nas-metrics-reader";
          rules = [
            {
              apiGroups = [ "" ];
              resources = [
                "nodes"
                "nodes/metrics"
                "nodes/proxy"
                "services"
                "services/proxy"
                "endpoints"
                "pods"
              ];
              verbs = [
                "get"
                "list"
                "watch"
              ];
            }
            {
              nonResourceURLs = [ "/metrics" ];
              verbs = [ "get" ];
            }
          ];
        }
        {
          apiVersion = "rbac.authorization.k8s.io/v1";
          kind = "ClusterRoleBinding";
          metadata.name = "ahara-nas-metrics-reader";
          roleRef = {
            apiGroup = "rbac.authorization.k8s.io";
            kind = "ClusterRole";
            name = "ahara-nas-metrics-reader";
          };
          subjects = [
            {
              kind = "ServiceAccount";
              name = "nas-metrics-reader";
              namespace = "kube-system";
            }
          ];
        }
      ];
    };

    "ahara-ci-deployer.yaml" = yaml.generate "ahara-ci-deployer.yaml" {
      apiVersion = "v1";
      kind = "List";
      items = [
        {
          apiVersion = "v1";
          kind = "ServiceAccount";
          metadata = {
            name = "github-ci-deployer";
            namespace = "kube-system";
          };
        }
        {
          apiVersion = "v1";
          kind = "Secret";
          metadata = {
            name = "github-ci-deployer-token";
            namespace = "kube-system";
            annotations."kubernetes.io/service-account.name" = "github-ci-deployer";
          };
          type = "kubernetes.io/service-account-token";
        }
        {
          apiVersion = "rbac.authorization.k8s.io/v1";
          kind = "ClusterRoleBinding";
          metadata.name = "ahara-ci-deployer";
          roleRef = {
            apiGroup = "rbac.authorization.k8s.io";
            kind = "ClusterRole";
            name = "cluster-admin";
          };
          subjects = [
            {
              kind = "ServiceAccount";
              name = "github-ci-deployer";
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
      rm -f "$dir/ahara-namespaces.yaml"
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
            namespace: default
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

  # Sync manifests via a dedicated oneshot unit rather than k3s ExecStartPre so
  # updating declarative RBAC/PriorityClass YAML hot-reloads in K3s without
  # forcing a k3s.service restart on NixOS activation.
  systemd.services.nas-k3s-sync-manifests = {
    description = "Sync declarative K3s platform manifests into K3s data-dir";
    wantedBy = [ "multi-user.target" ];
    after = [
      "zfs-mount.service"
      "zfs-ensure-datasets.service"
    ];
    before = [ "k3s.service" ];
    unitConfig.ConditionPathIsMountPoint = site.storage.mounts.k3s;
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${syncManifests}/bin/nas-k3s-sync-manifests";
    };
  };

  # K3s starts only when every dataset it and its pods mount is mounted, and
  # after ZFS convergence, manifest sync, and native PG 18.
  systemd.services.k3s = {
    after = [
      "zfs-mount.service"
      "zfs-ensure-datasets.service"
      "nas-k3s-sync-manifests.service"
      "postgresql.service"
    ];
    wants = [
      "nas-k3s-sync-manifests.service"
      "postgresql.service"
    ];
    unitConfig = {
      ConditionPathIsMountPoint = [
        site.storage.mounts.k3s
        site.storage.mounts.k3sPvc
        site.storage.mounts.sulion
        site.storage.mounts.observability
        site.samba.shares.music.path
      ];
    };
  };
}
