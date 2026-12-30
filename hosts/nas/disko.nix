# Boot-disk partition layout ONLY (UEFI ESP + ext4 root with POSIX ACLs).
# ZFS data disks are intentionally excluded from disko so OS installation and
# routine activation never risk erasing data pools.
{
  disk ? "/dev/disk/by-id/REPLACE_WITH_INSTALL_DISK",
  ...
}:
{
  disko.devices.disk.boot = {
    type = "disk";
    device = disk;
    content = {
      type = "gpt";
      partitions = {
        esp = {
          size = "1G";
          type = "EF00";
          content = {
            type = "filesystem";
            format = "vfat";
            extraArgs = [
              "-n"
              "boot"
            ];
            mountpoint = "/boot";
            mountOptions = [ "umask=0077" ];
          };
        };
        root = {
          size = "100%";
          content = {
            type = "filesystem";
            format = "ext4";
            extraArgs = [
              "-L"
              "nixos"
              "-m"
              "1"
            ];
            mountpoint = "/";
            mountOptions = [ "acl" ];
          };
        };
      };
    };
  };
}
