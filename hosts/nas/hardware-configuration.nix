# Hardware and boot configuration for the Supermicro appliance.
# Boot disk uses label-based mounts (boot / nixos) created by disko.nix.
# ZFS data pools are imported separately and never formatted by OS activation.
{
  site,
  lib,
  modulesPath,
  ...
}:
{
  imports = [
    (modulesPath + "/installer/scan/not-detected.nix")
  ];

  disko.enableConfig = false;

  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;

  # OpenZFS requires a stable 8-hex-char hostId from machine-values.json.
  networking.hostId = site.host.hostId;
  boot.supportedFilesystems = [ "zfs" ];
  boot.zfs.extraPools = [ site.storage.poolName ];
  boot.zfs.forceImportRoot = false;

  fileSystems."/" = {
    device = "/dev/disk/by-label/nixos";
    fsType = "ext4";
    options = [ "acl" ];
  };

  fileSystems."/boot" = {
    device = "/dev/disk/by-label/boot";
    fsType = "vfat";
    options = [ "umask=0077" ];
  };

  services.fstrim.enable = true;
  hardware.enableRedistributableFirmware = lib.mkDefault true;
}
