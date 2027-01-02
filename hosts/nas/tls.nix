# Native Nginx reverse proxy replacing Nginx Proxy Manager for *.local.ahara.io.
# Serves the household publicly-trusted wildcard certificate fetched from
# ahara-trust by modules/enroll.nix (no ACME client or placeholder cert here).
{
  site,
  lib,
  ...
}:
let
  t = site.tls;

  mkProxyVhost = name: cfg: {
    name = "${name}.${t.internalDomain}";
    value = {
      onlySSL = true;
      sslCertificate = t.certificate;
      sslCertificateKey = t.certificateKey;
      extraConfig = ''
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
      '';
      locations."/" = {
        proxyPass = cfg.upstream;
        proxyWebsockets = cfg.websocket or false;
      }
      // lib.optionalAttrs (cfg ? extraConfig && cfg.extraConfig != "") {
        extraConfig = cfg.extraConfig;
      };
    };
  };
in
{
  services.nginx = {
    enable = true;
    recommendedProxySettings = true;
    recommendedTlsSettings = true;
    recommendedOptimisation = true;
    recommendedGzipSettings = true;

    virtualHosts = {
      "${t.hostName}" = {
        default = true;
        onlySSL = true;
        sslCertificate = t.certificate;
        sslCertificateKey = t.certificateKey;
        extraConfig = ''
          add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        '';
        locations."= /healthz" = {
          return = "200 'ok\n'";
          extraConfig = "add_header Content-Type text/plain;";
        };
        locations."/" = {
          return = "404";
        };
      };
    }
    // lib.mapAttrs' mkProxyVhost t.proxyVhosts;
  };

  # Nginx waits until the distributed wildcard cert exists; if missing, it
  # fails cleanly instead of minting an untrusted self-signed stand-in.
  systemd.services.nginx = {
    after = [ "ahara-certificate.service" ];
    wants = [ "ahara-certificate.service" ];
    unitConfig.ConditionPathExists = [
      t.certificate
      t.certificateKey
    ];
  };
}
