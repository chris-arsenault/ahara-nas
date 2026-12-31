# Validation for the ahara-nas site attrset. Pure builtins — no nixpkgs — so
# tests and the flake can import it with zero dependencies. Mirrors
# ahara-vpn/lib/network-assertions.nix and ahara-collector/lib/site-assertions.nix.
let
  inherit (builtins)
    all
    any
    concatStringsSep
    div
    elem
    filter
    isAttrs
    isBool
    isInt
    isList
    isString
    length
    match
    split
    stringLength
    substring
    ;

  octet = "([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])";
  ipRe = "${octet}\\.${octet}\\.${octet}\\.${octet}";

  isIp = s: isString s && match ipRe s != null;
  isCidr = s: isString s && match "${ipRe}/([0-9]|[12][0-9]|3[0-2])" s != null;
  isMac = s: isString s && match "([0-9a-f]{2}:){5}[0-9a-f]{2}" s != null;
  isHostId = s: isString s && match "[0-9a-f]{8}" s != null;
  isSshKey = s: isString s && match "(ssh|sk-ssh)-[a-z0-9@.-]+ [A-Za-z0-9+/=]+( .*)?" s != null;
  isPort = p: isInt p && p >= 1 && p <= 65535;
  isAbsPath = s: isString s && match "/.+" s != null;

  hasPrefix =
    prefix: str:
    let
      plen = stringLength prefix;
    in
    stringLength str >= plen && substring 0 plen str == prefix;

  mod = a: b: a - b * (div a b);
  toIntList = s: map builtins.fromJSON (filter (x: isString x && x != "") (split "\\." s));

  ipToInt =
    ip:
    let
      p = toIntList ip;
    in
    (builtins.elemAt p 0) * 16777216
    + (builtins.elemAt p 1) * 65536
    + (builtins.elemAt p 2) * 256
    + (builtins.elemAt p 3);

  pow2 = n: if n == 0 then 1 else 2 * pow2 (n - 1);

  parseCidr =
    cidr:
    let
      parts = split "/" cidr;
      base = builtins.elemAt parts 0;
      prefix = builtins.fromJSON (builtins.elemAt parts 2);
      size = pow2 (32 - prefix);
      network = div (ipToInt base) size * size;
    in
    {
      inherit prefix size network;
      first = network;
      last = network + size - 1;
    };

  ipInCidr =
    ip: cidr:
    let
      c = parseCidr cidr;
      i = ipToInt ip;
    in
    i >= c.first && i <= c.last;

  cidrsOverlap =
    a: b:
    let
      ca = parseCidr a;
      cb = parseCidr b;
    in
    ca.first <= cb.last && cb.first <= ca.last;

  getPath =
    site: path:
    builtins.foldl' (acc: key: if isAttrs acc && acc ? ${key} then acc.${key} else null) site path;

  requiredFields = [
    {
      path = [
        "host"
        "name"
      ];
      check = s: isString s && match "[a-z][a-z0-9-]*" s != null;
      describe = "lowercase hostname";
    }
    {
      path = [
        "host"
        "stateVersion"
      ];
      check = s: isString s && match "[0-9]+\\.[0-9]+" s != null;
      describe = "NixOS state version";
    }
    {
      path = [
        "host"
        "hostId"
      ];
      check = isHostId;
      describe = "8-char lowercase hex ZFS hostId";
    }
    {
      path = [
        "host"
        "adminAuthorizedKeys"
      ];
      check = l: isList l && length l > 0 && all isSshKey l;
      describe = "non-empty list of SSH public keys";
    }
    {
      path = [
        "network"
        "interfaceMac"
      ];
      check = isMac;
      describe = "lowercase MAC address";
    }
    {
      path = [
        "network"
        "interfaceName"
      ];
      check = s: isString s && stringLength s > 0;
      describe = "interface name";
    }
    {
      path = [
        "network"
        "serversLanCidr"
      ];
      check = isCidr;
      describe = "IPv4 CIDR";
    }
    {
      path = [
        "network"
        "address"
      ];
      check = isIp;
      describe = "IPv4 address";
    }
    {
      path = [
        "network"
        "gatewayIp"
      ];
      check = isIp;
      describe = "IPv4 address";
    }
    {
      path = [
        "network"
        "dnsServers"
      ];
      check = l: isList l && length l > 0 && all isIp l;
      describe = "non-empty list of IPv4 addresses";
    }
    {
      path = [
        "network"
        "trustApplianceIp"
      ];
      check = isIp;
      describe = "IPv4 address";
    }
    {
      path = [
        "network"
        "devboxIp"
      ];
      check = isIp;
      describe = "IPv4 address";
    }
    {
      path = [
        "network"
        "homeLanCidr"
      ];
      check = isCidr;
      describe = "IPv4 CIDR";
    }
    {
      path = [
        "network"
        "secureWifiCidr"
      ];
      check = isCidr;
      describe = "IPv4 CIDR";
    }
    {
      path = [
        "network"
        "iotLanCidr"
      ];
      check = isCidr;
      describe = "IPv4 CIDR";
    }
    {
      path = [
        "network"
        "awsVpcCidr"
      ];
      check = isCidr;
      describe = "IPv4 CIDR";
    }
    {
      path = [
        "network"
        "wireguardCidr"
      ];
      check = isCidr;
      describe = "IPv4 CIDR";
    }
    {
      path = [
        "storage"
        "poolName"
      ];
      check = s: isString s && match "[a-zA-Z][a-zA-Z0-9_.-]*" s != null;
      describe = "ZFS pool name";
    }
    {
      path = [
        "storage"
        "poolOptions"
        "ashift"
      ];
      check = v: isInt v && (v == 12 || v == 13);
      describe = "ZFS ashift (12 or 13)";
    }
    {
      path = [
        "storage"
        "rootProperties"
      ];
      check = v: isAttrs v && length (builtins.attrNames v) > 0;
      describe = "non-empty ZFS root dataset property map";
    }
    {
      path = [
        "storage"
        "datasets"
      ];
      check = l: isList l && length l > 0 && all isAttrs l;
      describe = "non-empty list of declarative ZFS datasets";
    }
    {
      path = [
        "storage"
        "mounts"
        "postgres"
      ];
      check = isAbsPath;
      describe = "absolute path";
    }
    {
      path = [
        "storage"
        "mounts"
        "sulion"
      ];
      check = isAbsPath;
      describe = "absolute path";
    }
    {
      path = [
        "storage"
        "mounts"
        "observability"
      ];
      check = isAbsPath;
      describe = "absolute path";
    }
    {
      path = [
        "storage"
        "mounts"
        "shares"
      ];
      check = isAbsPath;
      describe = "absolute path";
    }
    {
      path = [
        "storage"
        "mounts"
        "k3s"
      ];
      check = isAbsPath;
      describe = "absolute path";
    }
    {
      path = [
        "storage"
        "mounts"
        "k3sPvc"
      ];
      check = isAbsPath;
      describe = "absolute path";
    }
    {
      path = [
        "postgres"
        "majorVersion"
      ];
      check = v: isInt v && v == 18;
      describe = "PostgreSQL major version 18";
    }
    {
      path = [
        "postgres"
        "port"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "postgres"
        "dataDir"
      ];
      check = isAbsPath;
      describe = "absolute path";
    }
    {
      path = [
        "samba"
        "workgroup"
      ];
      check = s: isString s && stringLength s > 0;
      describe = "SMB workgroup";
    }
    {
      path = [
        "samba"
        "shares"
      ];
      check = s: isAttrs s && length (builtins.attrNames s) > 0;
      describe = "non-empty SMB share map";
    }
    {
      path = [
        "tls"
        "certificate"
      ];
      check = isAbsPath;
      describe = "absolute path";
    }
    {
      path = [
        "tls"
        "certificateKey"
      ];
      check = isAbsPath;
      describe = "absolute path";
    }
    {
      path = [
        "tls"
        "authorityUrl"
      ];
      check = s: isString s && match "https://.+" s != null;
      describe = "HTTPS URL";
    }
    {
      path = [
        "tls"
        "workloadId"
      ];
      check = s: isString s && match "spiffe://.+" s != null;
      describe = "SPIFFE URI";
    }
    {
      path = [
        "k3s"
        "apiPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "k3s"
        "clusterCidr"
      ];
      check = isCidr;
      describe = "IPv4 CIDR";
    }
    {
      path = [
        "k3s"
        "serviceCidr"
      ];
      check = isCidr;
      describe = "IPv4 CIDR";
    }
    {
      path = [
        "k3s"
        "clusterDns"
      ];
      check = isIp;
      describe = "IPv4 address";
    }
    {
      path = [
        "deployment"
        "repoUrl"
      ];
      check = s: isString s && match "(https|git|ssh)://.*|git@.*" s != null;
      describe = "repository URL";
    }
    {
      path = [
        "deployment"
        "branch"
      ];
      check = s: isString s && stringLength s > 0;
      describe = "branch name";
    }
    {
      path = [
        "deployment"
        "pollIntervalMinutes"
      ];
      check = i: isInt i && i >= 1 && i <= 60;
      describe = "poll interval 1-60 minutes";
    }
    {
      path = [
        "observability"
        "nodeExporterPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "influxdbPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "victoriametricsPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "lokiPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "tempoHttpPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "alloyHttpPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "smartctlExporterPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "ipmiExporterPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "postgresExporterPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "zfsExporterPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "vmagentPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "vmalertPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "alertmanagerPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "observability"
        "alertSesBridgePort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "consoleApi"
        "port"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "consoleApi"
        "backendPort"
      ];
      check = isPort;
      describe = "port 1-65535";
    }
    {
      path = [
        "consoleApi"
        "caller"
      ];
      check = s: isString s && match "spiffe://.+" s != null;
      describe = "SPIFFE URI";
    }
    {
      path = [
        "aws"
        "region"
      ];
      check = s: isString s && stringLength s > 0;
      describe = "AWS region";
    }
    {
      path = [
        "aws"
        "backupsBucket"
      ];
      check = s: isString s && stringLength s > 0;
      describe = "S3 backup bucket name";
    }
    {
      path = [
        "aws"
        "alertFrom"
      ];
      check = s: isString s && match ".+@.+" s != null;
      describe = "sender email address";
    }
    {
      path = [
        "aws"
        "alertTo"
      ];
      check = s: isString s && match ".+@.+" s != null;
      describe = "recipient email address";
    }
  ];

  structureErrors =
    site:
    map (f: "site.${concatStringsSep "." f.path}: missing or not a ${f.describe}") (
      filter (
        f:
        let
          value = getPath site f.path;
        in
        value == null || !(f.check value)
      ) requiredFields
    );

  semanticErrors =
    site:
    let
      n = site.network;
      k = site.k3s;
      s = site.storage.mounts;
      externalCidrs = [
        n.serversLanCidr
        n.homeLanCidr
        n.secureWifiCidr
        n.iotLanCidr
        n.awsVpcCidr
        n.wireguardCidr
      ];
      shareErrors = concatLists (
        map (
          name:
          let
            sh = site.samba.shares.${name};
          in
          (
            if isAbsPath (sh.path or "") && hasPrefix "${s.shares}/" sh.path then
              [ ]
            else
              [ "site.samba.shares.${name}.path must live under storage.mounts.shares (${s.shares}/)" ]
          )
          ++ (
            if isBool (sh.readOnly or null) then
              [ ]
            else
              [ "site.samba.shares.${name}.readOnly must be a boolean" ]
          )
        ) (builtins.attrNames site.samba.shares)
      );
      datasetErrors =
        let
          pool = site.storage.poolName;
          dsList = site.storage.datasets;
          dsMountpoints = map (d: d.mountpoint or "") dsList;
        in
        concatLists (
          map (
            d:
            (
              if isString (d.name or null) && hasPrefix "${pool}/" d.name then
                [ ]
              else
                [ "site.storage.datasets entry '${d.name or "<missing>"}' must live under pool '${pool}/'" ]
            )
            ++ (
              if isAbsPath (d.mountpoint or "") then
                [ ]
              else
                [ "site.storage.datasets.${d.name or "<missing>"}.mountpoint must be an absolute path" ]
            )
            ++ (
              if isAttrs (d.properties or null) then
                [ ]
              else
                [ "site.storage.datasets.${d.name or "<missing>"}.properties must be an attrset" ]
            )
          ) dsList
        )
        ++ (
          if
            elem s.postgres dsMountpoints
            && elem s.sulion dsMountpoints
            && elem s.observability dsMountpoints
            && elem s.shares dsMountpoints
            && elem s.k3s dsMountpoints
            && elem s.k3sPvc dsMountpoints
          then
            [ ]
          else
            [
              "site.storage.datasets must declare mountpoints for postgres (${s.postgres}), sulion (${s.sulion}), observability (${s.observability}), shares (${s.shares}), k3s (${s.k3s}), and k3sPvc (${s.k3sPvc})"
            ]
        );
      concatLists = builtins.concatLists;
    in
    (
      if ipInCidr n.address n.serversLanCidr then
        [ ]
      else
        [ "site.network.address must be inside network.serversLanCidr" ]
    )
    ++ (
      if ipInCidr n.gatewayIp n.serversLanCidr then
        [ ]
      else
        [ "site.network.gatewayIp must be inside network.serversLanCidr" ]
    )
    ++ (
      if ipInCidr n.devboxIp n.serversLanCidr then
        [ ]
      else
        [ "site.network.devboxIp must be inside network.serversLanCidr" ]
    )
    ++ (
      if n.address != n.gatewayIp && n.address != n.devboxIp then
        [ ]
      else
        [ "site.network.address must differ from gatewayIp and devboxIp" ]
    )
    ++ (
      if !(cidrsOverlap k.clusterCidr k.serviceCidr) then
        [ ]
      else
        [ "site.k3s.clusterCidr and site.k3s.serviceCidr must not overlap" ]
    )
    ++ (
      if !(any (c: cidrsOverlap k.clusterCidr c) externalCidrs) then
        [ ]
      else
        [
          "site.k3s.clusterCidr must not overlap any LAN, WireGuard, or AWS VPC CIDR (note: default 10.42.0.0/16 collides with AWS VPC 10.42.20.0/23!)"
        ]
    )
    ++ (
      if !(any (c: cidrsOverlap k.serviceCidr c) externalCidrs) then
        [ ]
      else
        [ "site.k3s.serviceCidr must not overlap any LAN, WireGuard, or AWS VPC CIDR" ]
    )
    ++ (
      if ipInCidr k.clusterDns k.serviceCidr then
        [ ]
      else
        [ "site.k3s.clusterDns must be inside site.k3s.serviceCidr" ]
    )
    ++ (
      if hasPrefix "${s.postgres}/" site.postgres.dataDir then
        [ ]
      else
        [ "site.postgres.dataDir must live under storage.mounts.postgres (${s.postgres}/)" ]
    )
    ++ shareErrors
    ++ datasetErrors;

  validateSite =
    site:
    let
      structural = structureErrors site;
    in
    if structural != [ ] then structural else semanticErrors site;

  assertValid =
    site:
    let
      errors = validateSite site;
    in
    if errors == [ ] then
      site
    else
      throw "site validation failed:\n  - ${concatStringsSep "\n  - " errors}";
in
{
  inherit
    isIp
    isCidr
    isMac
    isHostId
    parseCidr
    ipInCidr
    cidrsOverlap
    validateSite
    assertValid
    ;
}
