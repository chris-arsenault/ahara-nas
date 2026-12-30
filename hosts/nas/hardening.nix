# Access control and declarative local identities reconciled with live
# Supermicro TrueNAS UIDs/GIDs (2026-12-30).
# SSH is strictly key-only for `ops` and restricted at the firewall to the
# ahara-trust appliance (192.168.67.2).
{ site, pkgs, ... }:
{
  services.openssh = {
    enable = true;
    openFirewall = false;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      PermitRootLogin = "no";
      AllowUsers = [ "ops" ];
    };
  };

  users.mutableUsers = false;

  users.groups = {
    share.gid = 3000;
    tsonu.gid = 3001;
    observability.gid = 2401;
    sulion.gid = 7321;
    legato.gid = 42173;
    media.gid = 1001;
  };

  users.users = {
    ops = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
      openssh.authorizedKeys.keys = site.host.adminAuthorizedKeys;
    };

    # Primary SMB share owner (matches live TrueNAS share uid=3001 gid=3000).
    share = {
      isNormalUser = true;
      uid = 3001;
      group = "share";
      extraGroups = [ "legato" ];
      shell = "${pkgs.shadow}/bin/nologin";
    };

    # Secondary household SMB account (matches live TrueNAS tsonu uid=3003 gid=3001).
    tsonu = {
      isNormalUser = true;
      uid = 3003;
      group = "tsonu";
      extraGroups = [
        "share"
        "legato"
      ];
      shell = "${pkgs.shadow}/bin/nologin";
    };

    # Restricted read-only SMB verification/media account (no SSH login).
    media = {
      isSystemUser = true;
      uid = 1001;
      group = "media";
      extraGroups = [ "share" ];
      shell = "${pkgs.shadow}/bin/nologin";
    };

    # Sulion canonical identity (matches live TrueNAS & sulion-enclave UID/GID 7321).
    sulion = {
      isSystemUser = true;
      uid = 7321;
      group = "sulion";
      extraGroups = [ "share" ];
      shell = "${pkgs.shadow}/bin/nologin";
    };

    # Legato sample library identity (matches live TrueNAS UID/GID 42173).
    legato = {
      isSystemUser = true;
      uid = 42173;
      group = "legato";
      shell = "${pkgs.shadow}/bin/nologin";
    };

    # Observability stack identity (matches ahara-observability UID/GID 2401).
    observability = {
      isSystemUser = true;
      uid = 2401;
      group = "observability";
      shell = "${pkgs.shadow}/bin/nologin";
    };
  };

  security.sudo.wheelNeedsPassword = false;
  services.getty.autologinUser = "ops";
}
