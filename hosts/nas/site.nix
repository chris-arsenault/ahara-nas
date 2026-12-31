# Single composition point for the ahara-nas appliance.
# Versioned topology lives in topology.json (reviewed in Git).
# Hardware and access identity live in /var/lib/ahara-nas/machine-values.json
# on the Supermicro and are overlaid at build time.
#
#   import ./site.nix { }                         -> production site
#   import ./site.nix { machineValues = ...; }    -> test hardware variant
{
  topology ? removeAttrs (builtins.fromJSON (builtins.readFile ./topology.json)) [ "_comment" ],
  machineValues ? removeAttrs (builtins.fromJSON (builtins.readFile ./machine-values.json)) [
    "_comment"
  ],
}:
let
  v = topology;
  m = machineValues;
  sitelib = import ../../lib/site-assertions.nix;
  n = v.network;
  prefixLength = (sitelib.parseCidr n.serversLanCidr).prefix;
  internalDomain = v.tls.internalDomain;
in
{
  host = {
    name = v.hostName;
    stateVersion = v.stateVersion;
    hostId = m.hostId;
    adminAuthorizedKeys = m.adminAuthorizedKeys;
  };

  network = {
    inherit (n)
      serversLanCidr
      address
      ipmiAddress
      gatewayIp
      dnsServers
      trustApplianceIp
      collectorIp
      devboxIp
      homeLanCidr
      secureWifiCidr
      iotLanCidr
      awsVpcCidr
      wireguardCidr
      ;
    inherit prefixLength;
    interfaceMac = m.interfaceMac;
    interfaceName = "lan0";
    lanClientCidrs = [
      n.homeLanCidr
      n.secureWifiCidr
    ];
  };

  storage = v.storage;
  postgres = v.postgres;
  samba = v.samba;

  tls = {
    inherit (v.tls)
      authorityUrl
      workloadId
      internalDomain
      proxyVhosts
      ;
    hostName = "${v.hostName}.${internalDomain}";
    certificate = "/var/lib/ahara-nas-tls/wildcard.crt";
    certificateKey = "/var/lib/ahara-nas-tls/wildcard.key";
  };

  k3s = v.k3s // {
    hostName = "k3s.${internalDomain}";
  };

  observability = v.observability;
  consoleApi = v.consoleApi // {
    hostName = "${v.hostName}.${internalDomain}";
    authority = "/var/lib/ahara-identity/authority.pem";
  };
  identity = {
    dir = "/var/lib/ahara-identity";
    certificate = "/var/lib/ahara-identity/identity.crt";
    key = "/var/lib/ahara-identity/identity.key";
    authority = "/var/lib/ahara-identity/authority.pem";
  };
  aws = v.aws;
  deployment = v.deployment;
}
