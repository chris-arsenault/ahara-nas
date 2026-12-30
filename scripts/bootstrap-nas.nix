{
  pkgs,
  self,
  diskoPackage,
}:
pkgs.writeShellApplication {
  name = "bootstrap-nas";
  runtimeInputs = with pkgs; [
    coreutils
    gnugrep
    gnused
    iproute2
    nixos-install-tools
    openssl
    util-linux
  ];
  text = ''
    export NAS_BOOTSTRAP_FLAKE=${self}
    export NAS_DISKO=${diskoPackage}/bin/disko
    export NAS_RENDER_MACHINE=${./render-machine-values.sh}
    exec ${pkgs.bash}/bin/bash ${./bootstrap-nas.sh} "$@"
  '';
}
