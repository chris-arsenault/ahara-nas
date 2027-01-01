{
  description = "Ahara NAS & Sulion Control Plane NixOS appliance (Supermicro)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    disko = {
      # Pinned by rev: the bootstrap installer runs disko from this flake on
      # bare hardware, so the exact behavior must not drift under us.
      url = "github:nix-community/disko/ff8702b4de27f72b4c78573dfb89ec74e36abdf1";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      disko,
    }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      sitelib = import ./lib/site-assertions.nix;
      site = sitelib.assertValid (import ./hosts/nas/site.nix { });
    in
    {
      formatter.${system} = pkgs.nixfmt-tree;

      nixosConfigurations.nas = nixpkgs.lib.nixosSystem {
        inherit system;
        specialArgs = { inherit site sitelib; };
        modules = [
          disko.nixosModules.disko
          ./hosts/nas/configuration.nix
        ];
      };

      # Boot disk layout ONLY. ZFS data pool creation is intentionally separate
      # from OS provisioning so routine installs never wipe data pools.
      # Callers pass --argstr disk /dev/disk/by-id/...
      diskoConfigurations.nas =
        {
          disk ? "/dev/disk/by-id/REPLACE_WITH_INSTALL_DISK",
          ...
        }:
        import ./hosts/nas/disko.nix { inherit disk; };

      packages.${system} = {
        bootstrap-nas = import ./scripts/bootstrap-nas.nix {
          inherit pkgs self;
          diskoPackage = disko.packages.${system}.disko;
        };
        init-data-pool = import ./scripts/init-data-pool.nix {
          inherit pkgs self;
        };
      };

      apps.${system} = builtins.mapAttrs (_: pkg: {
        type = "app";
        program = pkgs.lib.getExe pkg;
      }) self.packages.${system};

      checks.${system} = {
        site-validation = import ./tests/site-validation.nix { inherit pkgs; };
        unit-wiring = import ./tests/unit-wiring.nix {
          inherit pkgs site;
          nasConfig = self.nixosConfigurations.nas.config;
        };
        console-api-tests =
          pkgs.runCommand "ahara-nas-console-api-tests"
            {
              nativeBuildInputs = [ pkgs.python3 ];
            }
            ''
              python3 -m unittest discover -s ${./scripts/console-api} -v
              touch "$out"
            '';
        nas-update-tests =
          let
            nasUpdateExec =
              self.nixosConfigurations.nas.config.systemd.services.nas-update.serviceConfig.ExecStart;
          in
          pkgs.runCommand "ahara-nas-update-tests"
            {
              nativeBuildInputs = [
                pkgs.bash
                pkgs.coreutils
                pkgs.git
                pkgs.gnugrep
                pkgs.jq
              ];
            }
            ''
              bash ${./tests/test-nas-update.sh} ${nasUpdateExec}
              touch "$out"
            '';
        textfile-metrics-tests = import ./tests/textfile-metrics-tests.nix {
          inherit pkgs;
          nasConfig = self.nixosConfigurations.nas.config;
        };
        nas-system = self.nixosConfigurations.nas.config.system.build.toplevel;
        nas-vm-core = import ./tests/nas-vm-core.nix { inherit pkgs; };
        nas-vm-k3s = import ./tests/nas-vm-k3s.nix { inherit pkgs; };
        nas-vm = self.checks.${system}.nas-vm-k3s;
      };
    };
}
