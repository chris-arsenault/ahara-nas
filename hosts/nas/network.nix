# Single-homed servers-segment networking + source-pinned nftables firewall.
# Inter-VLAN traffic also passes through ahara-vpn (gateway); this firewall
# enforces host-level defense in depth so nothing relies solely on the router.
{
  site,
  lib,
  ...
}:
let
  n = site.network;
  k = site.k3s;
  lanClients = lib.concatStringsSep ", " n.lanClientCidrs;
  httpsClients = lib.concatStringsSep ", " (n.lanClientCidrs ++ [ n.serversLanCidr ]);
  k3sClients = lib.concatStringsSep ", " (
    n.lanClientCidrs
    ++ [
      "${n.devboxIp}/32"
      n.awsVpcCidr
    ]
  );
  pgClients = lib.concatStringsSep ", " [
    "${n.devboxIp}/32"
    n.awsVpcCidr
    k.clusterCidr
  ];
  awsHttpClients = lib.concatStringsSep ", " (n.lanClientCidrs ++ [ n.awsVpcCidr ]);
  obsClients = lib.concatStringsSep ", " (
    n.lanClientCidrs
    ++ [
      n.serversLanCidr
      n.awsVpcCidr
    ]
  );
in
{
  networking.useDHCP = false;
  networking.useNetworkd = true;
  networking.enableIPv6 = false;

  systemd.network.enable = true;

  systemd.network.links."10-${n.interfaceName}" = {
    matchConfig.MACAddress = n.interfaceMac;
    linkConfig.Name = n.interfaceName;
  };

  systemd.network.networks."20-${n.interfaceName}" = {
    matchConfig.Name = n.interfaceName;
    address = [ "${n.address}/${toString n.prefixLength}" ];
    routes = [ { Gateway = n.gatewayIp; } ];
    dns = n.dnsServers;
    networkConfig = {
      DHCP = "no";
      IPv6AcceptRA = false;
      LinkLocalAddressing = "no";
    };
  };

  networking.nftables.enable = true;
  networking.firewall = {
    enable = true;
    # Allow K3s pod/flannel interfaces to reach host PostgreSQL 18 and each other
    # while keeping external interfaces strictly default-drop.
    trustedInterfaces = [
      "cni0"
      "flannel.1"
    ];
    extraInputRules = ''
      ip saddr ${n.trustApplianceIp}/32 tcp dport 22 accept comment "nas:ssh-admin"
      ip saddr ${n.trustApplianceIp}/32 tcp dport ${toString site.consoleApi.port} accept comment "nas:console-api"
      ip saddr { ${httpsClients} } tcp dport 443 accept comment "nas:https"
      ip saddr { ${lanClients} } tcp dport 445 accept comment "nas:smb"
      ip saddr { ${pgClients} } tcp dport ${toString site.postgres.port} accept comment "nas:postgres"
      ip saddr { ${k3sClients} } tcp dport ${toString k.apiPort} accept comment "nas:k3s-api"
      ip saddr ${n.devboxIp}/32 tcp dport 30081 accept comment "nas:sulion-node"
      ip saddr ${n.devboxIp}/32 tcp dport 5361 accept comment "nas:embeddings"
      ip saddr { ${awsHttpClients} } tcp dport { 7882, 8095, 30038, 30080 } accept comment "nas:aws-http"
      ip saddr ${n.iotLanCidr} tcp dport 7882 accept comment "nas:airwave-iot"
      ip saddr { ${obsClients} } tcp dport { 3100, 4317, 4318, 8428 } accept comment "nas:observability-ingest"
      ip saddr { ${lanClients} } tcp dport { 7880, 8085, 18086, 30091 } accept comment "nas:lan-apps"
      ip saddr { ${n.serversLanCidr}, ${lanClients} } tcp dport ${toString site.observability.nodeExporterPort} accept comment "nas:node-exporter"
    '';
  };
}
