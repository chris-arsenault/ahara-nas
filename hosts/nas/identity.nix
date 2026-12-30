# Machine identity and shared household wildcard certificate enrollment
# against ahara-trust (192.168.67.2:8443). Uses the byte-identical mirrored
# modules/enroll.nix client so no ACME or cloud credentials live on the NAS.
{ site, ... }:
{
  imports = [ ../../modules/enroll.nix ];

  ahara.enroll = {
    enable = true;
    authorityUrl = site.tls.authorityUrl;
    workloadId = site.tls.workloadId;
    intervalMinutes = 60;
    certificate = {
      enable = true;
      destination = site.tls.certificate;
      keyDestination = site.tls.certificateKey;
      owner = "root:nginx";
      reloadUnits = [ "nginx.service" ];
    };
  };
}
