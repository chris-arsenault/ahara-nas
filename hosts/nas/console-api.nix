# Native NAS management & observability API behind mTLS Nginx (:8440).
# Mirrors ahara-vpn/hosts/gateway/config-api.nix:
#   - Loopback backend (`127.0.0.1:9702`), never exposed directly on LAN.
#   - Nginx listens on 192.168.66.3:8440 with the shared wildcard certificate,
#     verifies client certificates against the pinned household CA, and admits
#     ONLY `spiffe://ahara/appliance/trust`.
{
  site,
  pkgs,
  ...
}:
let
  api = site.consoleApi;
  obs = site.observability;
  n = site.network;
  t = site.tls;
  topoJson = pkgs.writeText "nas-topology.json" (builtins.readFile ./topology.json);
in
{
  systemd.services.nas-console-api = {
    description = "Ahara NAS operator console API (loopback behind mTLS Nginx)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    path = with pkgs; [
      coreutils
      ipmitool
      postgresql_18
      samba4Full
      smartmontools
      systemd
      util-linux
      zfs
    ];
    serviceConfig = {
      Type = "simple";
      ExecStart = "${pkgs.python3}/bin/python3 ${../../scripts/console-api/nas_console_api.py}";
      Environment = [
        "NAS_API_HOST=127.0.0.1"
        "NAS_API_PORT=${toString api.backendPort}"
        "NAS_ZFS_POOL=${site.storage.poolName}"
        "NAS_VM_URL=http://127.0.0.1:${toString obs.victoriametricsPort}"
        "NAS_VMALERT_URL=http://127.0.0.1:${toString obs.vmalertPort}"
        "NAS_ALERTMANAGER_URL=http://127.0.0.1:${toString obs.alertmanagerPort}"
        "NAS_LOKI_URL=http://127.0.0.1:${toString obs.lokiPort}"
        "NAS_KUBECONFIG=/etc/rancher/k3s/k3s.yaml"
        "NAS_TOPOLOGY_FILE=${topoJson}"
        "NAS_PG_PORT=${toString site.postgres.port}"
        "NAS_BACKUP_REPO=s3:https://s3.${site.aws.region}.amazonaws.com/${site.aws.backupsBucket}/restic"
        "NAS_SULION_URL=http://127.0.0.1:30080"
      ];
      Restart = "on-failure";
      RestartSec = "5s";
      PrivateTmp = true;
      NoNewPrivileges = true;
    };
  };

  # mTLS vhost for manage.local.ahara.io -> /nas/ upstream proxy.
  services.nginx.virtualHosts."${api.hostName}-console-api" = {
    serverName = api.hostName;
    onlySSL = true;
    http2 = false;
    listen = [
      {
        addr = n.address;
        port = api.port;
        ssl = true;
      }
    ];
    sslCertificate = t.certificate;
    sslCertificateKey = t.certificateKey;
    extraConfig = ''
      ssl_client_certificate ${api.authority};
      ssl_verify_client on;
      ssl_verify_depth 2;
    '';
    locations."/" = {
      proxyPass = "http://127.0.0.1:${toString api.backendPort}";
      extraConfig = ''
        if ($ssl_client_s_dn !~ "CN=${api.caller}") {
          return 403;
        }
        proxy_read_timeout 30s;
      '';
    };
  };

  # Ensure Nginx also waits for the pinned CA before loading the mTLS vhost.
  systemd.services.nginx.unitConfig.ConditionPathExists = [ api.authority ];
}
