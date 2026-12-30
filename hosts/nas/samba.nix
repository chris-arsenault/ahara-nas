# SMB3 Windows/macOS file sharing, reusing the proven Samba settings from
# sulion/nix/modules/sulion-samba.nix (SMB3-only, POSIX ACL inheritance,
# DOS xattrs, macOS fruit streams, zero guest access).
# Guarded by ConditionPathIsMountPoint on the shares dataset so an unmounted
# ZFS pool never serves empty directories from the boot disk.
{
  site,
  lib,
  pkgs,
  ...
}:
let
  mkShare =
    _name: sh:
    {
      "path" = sh.path;
      "comment" = sh.comment;
      "browseable" = "yes";
      "read only" = if sh.readOnly then "yes" else "no";
      "guest ok" = "no";
      "valid users" = lib.concatStringsSep " " sh.validUsers;
      "inherit owner" = "yes";
      "inherit permissions" = "yes";
      "inherit acls" = "yes";
      "map acl inherit" = "yes";
      "create mask" = "0660";
      "force create mode" = "0660";
      "directory mask" = "0770";
      "force directory mode" = "02770";
      "vfs objects" = "acl_xattr fruit streams_xattr";
      "acl_xattr:ignore system acls" = "no";
      "fruit:metadata" = "stream";
      "fruit:resource" = "stream";
      "fruit:posix_rename" = "yes";
    }
    // lib.optionalAttrs (sh ? writeList && sh.writeList != [ ]) {
      "write list" = lib.concatStringsSep " " sh.writeList;
    };
in
{
  services.samba = {
    enable = true;
    package = pkgs.samba4Full;
    openFirewall = false;
    nmbd.enable = false;
    winbindd.enable = false;
    settings = {
      global = {
        "server role" = "standalone server";
        "security" = "user";
        "workgroup" = site.samba.workgroup;
        "server min protocol" = "SMB3";
        "server max protocol" = "SMB3";
        "map to guest" = "never";
        "interfaces" = "127.0.0.1 ${site.network.serversLanCidr}";
        "bind interfaces only" = "yes";
        "ea support" = "yes";
        "store dos attributes" = "yes";
        "map archive" = "no";
        "map hidden" = "no";
        "map system" = "no";
        "map readonly" = "no";
        "fruit:aapl" = "yes";
      };
    }
    // builtins.mapAttrs mkShare site.samba.shares;
  };

  # Refuse to start smbd if the shares dataset is not mounted.
  systemd.services.samba-smbd.unitConfig = {
    ConditionPathIsMountPoint = site.storage.mounts.shares;
    RequiresMountsFor = [ site.storage.mounts.shares ];
  };
}
