# Shared single-node VM module for ahara-nas VM contract suites
# (nas-vm-core and nas-vm-k3s).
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
{
  inherit sitelib testSite;

  mkNasVm =
    {
      name,
      testScript,
      memorySize ? 4096,
      cores ? 2,
    }:
    pkgs.testers.runNixOSTest {
      inherit name testScript;
      requiredFeatures.kvm = false;
      globalTimeout = 1800;

      node.specialArgs = {
        site = testSite;
        inherit sitelib;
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
          virtualisation.memorySize = memorySize;
          virtualisation.cores = cores;
          virtualisation.diskSize = 4096;
          virtualisation.emptyDiskImages = [ 2048 ];

          networking.hostName = "nas-test";
          networking.hostId = testSite.host.hostId;
          system.stateVersion = "26.05";

          environment.systemPackages = with pkgs; [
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

              openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
                -subj "/CN=ahara-test-ca" \
                -keyout ${testSite.identity.dir}/test-ca.key -out ${testSite.identity.authority}
              chmod 644 ${testSite.identity.authority}

              openssl req -new -newkey rsa:2048 -nodes \
                -subj '/CN=spiffe:\/\/ahara\/appliance\/trust' \
                -keyout /tmp/trust-client.key -out /tmp/trust-client.csr
              openssl x509 -req -in /tmp/trust-client.csr \
                -CA ${testSite.identity.authority} -CAkey ${testSite.identity.dir}/test-ca.key \
                -CAcreateserial -out /tmp/trust-client.crt -days 1 -sha256

              openssl req -new -newkey rsa:2048 -nodes \
                -subj '/CN=spiffe:\/\/ahara\/appliance\/gateway' \
                -keyout /tmp/wrong-client.key -out /tmp/wrong-client.csr
              openssl x509 -req -in /tmp/wrong-client.csr \
                -CA ${testSite.identity.authority} -CAkey ${testSite.identity.dir}/test-ca.key \
                -CAcreateserial -out /tmp/wrong-client.crt -days 1 -sha256
            '';
          };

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
    };
}
