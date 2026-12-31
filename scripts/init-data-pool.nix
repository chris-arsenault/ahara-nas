{
  pkgs,
  self,
}:
pkgs.writeShellApplication {
  name = "init-data-pool";
  runtimeInputs = with pkgs; [
    acl
    coreutils
    jq
    systemdMinimal
    util-linux
    zfs
  ];
  text = ''
    export NAS_TOPOLOGY_JSON=${self}/hosts/nas/topology.json
    exec ${pkgs.bash}/bin/bash ${./init-data-pool.sh} "$@"
  '';
}
