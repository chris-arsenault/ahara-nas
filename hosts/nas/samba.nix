# SMB3 Windows/macOS file sharing, reusing the proven Samba settings from
# sulion/nix/modules/sulion-samba.nix (SMB3-only, POSIX ACL inheritance,
# DOS xattrs, macOS fruit streams) with passwordless guest access on household
# shares plus optional authenticated login (e.g. `share`) for fresh Windows 11
# clients that have not enabled insecure guest logons yet.
# Guarded by ConditionPathIsMountPoint on the shares dataset so an unmounted
# ZFS pool never serves empty directories from the boot disk.
{
  site,
  lib,
  pkgs,
  ...
}:
let
  hasGuestShare = builtins.any (sh: sh.guestOk or false) (builtins.attrValues site.samba.shares);
  mkShare =
    _name: sh:
    let
      guestOk = sh.guestOk or false;
    in
    {
      "path" = sh.path;
      "comment" = sh.comment;
      "browseable" = "yes";
      "read only" = if sh.readOnly then "yes" else "no";
      "guest ok" = if guestOk then "yes" else "no";
      "inherit owner" = "yes";
      "inherit permissions" = "yes";
      "inherit acls" = "yes";
      "map acl inherit" = "yes";
      "create mask" = "0664";
      "force create mode" = "0664";
      "directory mask" = "0775";
      "force directory mode" = "02775";
      "vfs objects" = "acl_xattr fruit streams_xattr";
      "acl_xattr:ignore system acls" = "no";
      "fruit:metadata" = "stream";
      "fruit:resource" = "stream";
      "fruit:posix_rename" = "yes";
    }
    // lib.optionalAttrs guestOk {
      "force user" = sh.owner;
      "force group" = sh.group;
    }
    // lib.optionalAttrs (sh ? validUsers && sh.validUsers != [ ]) {
      "valid users" = lib.concatStringsSep " " sh.validUsers;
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
        "map to guest" = if hasGuestShare then "bad user" else "never";
        "interfaces" = "127.0.0.1 ${site.network.serversLanCidr}";
        "bind interfaces only" = "yes";
        "ea support" = "yes";
        "store dos attributes" = "yes";
        "map archive" = "no";
        "map hidden" = "no";
        "map system" = "no";
        "map readonly" = "no";
        "fruit:aapl" = "yes";
      }
      // lib.optionalAttrs hasGuestShare {
        "guest account" = site.samba.guestAccount or "share";
      };
    }
    // builtins.mapAttrs mkShare site.samba.shares;
  };

  # Refuse to start smbd unless the shares parent and every share dataset are
  # mounted, and order explicitly after ZFS mount + dataset convergence.
  systemd.services.samba-smbd = {
    after = [
      "zfs-mount.service"
      "zfs-ensure-datasets.service"
    ];
    unitConfig = {
      ConditionPathIsMountPoint = [
        site.storage.mounts.shares
      ]
      ++ map (sh: sh.path) (builtins.attrValues site.samba.shares);
    };
  };
}
