# Top-level NixOS host configuration for ahara-nas (Supermicro).
# Composes hardware, networking, OpenZFS storage + mount guards, SMB3 Samba,
# native PostgreSQL 18, native Nginx wildcard TLS via ahara-trust, single-node
# K3s (with separate sulion & app namespaces + read-only agent RBAC), host
# observability, pull-based updates, and hardening.
{
  site,
  pkgs,
  ...
}:
{
  imports = [
    ./hardware-configuration.nix
    ./network.nix
    ./storage.nix
    ./hardening.nix
    ./identity.nix
    ./tls.nix
    ./samba.nix
    ./postgres.nix
    ./k3s.nix
    ./observability.nix
    ./backup.nix
    ./console-api.nix
    ./deployment.nix
  ];

  networking.hostName = site.host.name;
  system.stateVersion = site.host.stateVersion;
  time.timeZone = "UTC";
  i18n.defaultLocale = "en_US.UTF-8";

  nix.settings = {
    experimental-features = [
      "nix-command"
      "flakes"
    ];
    auto-optimise-store = true;
  };
  nix.gc = {
    automatic = true;
    dates = "weekly";
    options = "--delete-older-than 30d";
  };

  environment.systemPackages = with pkgs; [
    acl
    age
    attr
    cifs-utils
    curl
    git
    htop
    ipmitool
    jq
    kubectl
    lsof
    postgresql_18
    rsync
    smartmontools
    sqlite
    tmux
    zfs
  ];
}
