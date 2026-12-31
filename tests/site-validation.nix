# Pure evaluation checks for hosts/nas/site.nix and lib/site-assertions.nix.
{ pkgs }:
let
  sitelib = import ../lib/site-assertions.nix;
  baseTopology = removeAttrs (builtins.fromJSON (
    builtins.readFile ../hosts/nas/topology.json
  )) [ "_comment" ];
  baseMachine = removeAttrs (builtins.fromJSON (
    builtins.readFile ../hosts/nas/machine-values.json
  )) [ "_comment" ];

  mkSite =
    {
      topology ? baseTopology,
      machineValues ? baseMachine,
    }:
    import ../hosts/nas/site.nix {
      inherit topology machineValues;
    };

  hasErr =
    substr: errs:
    builtins.any (e: builtins.match ".*${substr}.*" e != null) errs;

  cases = [
    {
      name = "production site is valid";
      ok = sitelib.validateSite (mkSite { }) == [ ];
    }
    {
      name = "default k3s CIDR 10.42.0.0/16 colliding with AWS VPC 10.42.20.0/23 is rejected";
      ok = hasErr "clusterCidr must not overlap" (
        sitelib.validateSite (
          mkSite {
            topology = baseTopology // {
              k3s = baseTopology.k3s // {
                clusterCidr = "10.42.0.0/16";
              };
            };
          }
        )
      );
    }
    {
      name = "overlapping k3s clusterCidr and serviceCidr is rejected";
      ok = hasErr "must not overlap" (
        sitelib.validateSite (
          mkSite {
            topology = baseTopology // {
              k3s = baseTopology.k3s // {
                serviceCidr = "10.244.128.0/17";
                clusterDns = "10.244.128.10";
              };
            };
          }
        )
      );
    }
    {
      name = "non-HTTPS observability cognitoIssuer is rejected";
      ok = hasErr "cognitoIssuer" (
        sitelib.validateSite (
          mkSite {
            topology = baseTopology // {
              observability = baseTopology.observability // {
                cognitoIssuer = "http://insecure.example";
              };
            };
          }
        )
      );
    }
    {
      name = "invalid ZFS hostId is rejected";
      ok = hasErr "hostId" (
        sitelib.validateSite (
          mkSite {
            machineValues = baseMachine // {
              hostId = "not-hex!";
            };
          }
        )
      );
    }
    {
      name = "postgres dataDir outside postgres mountpoint is rejected";
      ok = hasErr "postgres.dataDir must live under" (
        sitelib.validateSite (
          mkSite {
            topology = baseTopology // {
              postgres = baseTopology.postgres // {
                dataDir = "/var/lib/postgresql/18";
              };
            };
          }
        )
      );
    }
    {
      name = "samba share outside shares mountpoint is rejected";
      ok = hasErr "must live under storage.mounts.shares" (
        sitelib.validateSite (
          mkSite {
            topology = baseTopology // {
              samba = baseTopology.samba // {
                shares = baseTopology.samba.shares // {
                  rogue = {
                    path = "/etc";
                    comment = "bad";
                    validUsers = [ "chris" ];
                    readOnly = true;
                  };
                };
              };
            };
          }
        )
      );
    }
    {
      name = "missing declarative postgres dataset is rejected";
      ok = hasErr "must declare mountpoints for postgres" (
        sitelib.validateSite (
          mkSite {
            topology = baseTopology // {
              storage = baseTopology.storage // {
                datasets = builtins.filter (d: d.name != "data/postgres") baseTopology.storage.datasets;
              };
            };
          }
        )
      );
    }
  ];

  failures = builtins.filter (c: !c.ok) cases;
in
assert
  failures == [ ]
  || throw "site-validation failed: ${builtins.concatStringsSep ", " (map (c: c.name) failures)}";
pkgs.runCommand "ahara-nas-site-validation" { } ''
  echo "Validated ${toString (builtins.length cases)} site-assertion cases." > "$out"
''
