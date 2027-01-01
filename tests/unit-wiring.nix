# Fast eval- and build-time systemd unit & hardware-config wiring checks.
# Catches sandboxing, device-access, timer-coupling, and config-generation bugs
# in <2s before QEMU ever boots (mirroring ahara-trust's acme-unit-wiring).
{
  pkgs,
  nasConfig,
  site,
}:
let
  svcs = nasConfig.systemd.services;
  timers = nasConfig.systemd.timers;
  hasEnvPrefix = prefix: env: builtins.any (e: pkgs.lib.hasPrefix prefix e) env;
  hasElem = val: list: builtins.elem val list;

  # 1. Sandboxed AWS CLI units must have writable HOME=/tmp inside PrivateTmp
  #    so botocore/STS credential caching never hits read-only /root/.aws.
  awsUnits = [
    "nas-heartbeat"
    "nas-alert-ses-bridge"
    "nas-backup"
  ];
  awsChecks = builtins.all (
    name:
    let
      sc = svcs.${name}.serviceConfig;
    in
    assert
      hasEnvPrefix "AWS_CONFIG_FILE=" (sc.Environment or [ ]) || throw "${name} lacks AWS_CONFIG_FILE";
    assert
      hasElem "HOME=/tmp" (sc.Environment or [ ])
      || throw "${name} lacks HOME=/tmp (botocore fails under ProtectHome=true)";
    assert (sc.PrivateTmp or false) == true || throw "${name} must set PrivateTmp = true";
    true
  ) awsUnits;

  # Credential wiring for each AWS unit
  heartbeatUnit = svcs.nas-heartbeat;
  backupUnit = svcs.nas-backup;
  sesBridgeUnit = svcs.nas-alert-ses-bridge;

  credChecks =
    assert
      hasElem "ahara-identity-key:${site.identity.key}" (
        heartbeatUnit.serviceConfig.LoadCredential or [ ]
      )
      || throw "nas-heartbeat lacks LoadCredential for machine identity key";
    assert
      (heartbeatUnit.unitConfig.ConditionPathExists or "") == site.identity.certificate
      || throw "nas-heartbeat must gate on ConditionPathExists = identity.certificate";
    assert
      hasElem "ahara-identity-key:${site.identity.key}" (backupUnit.serviceConfig.LoadCredential or [ ])
      || throw "nas-backup lacks LoadCredential for machine identity key";
    assert
      hasElem "-${site.identity.dir}" (sesBridgeUnit.serviceConfig.ReadOnlyPaths or [ ])
      || throw "nas-alert-ses-bridge lacks ReadOnlyPaths for identity dir";
    true;

  # 2. In-band /dev/ipmi0 hardware access for prometheus-ipmi-exporter
  ipmiSvc = svcs.prometheus-ipmi-exporter;
  ipmiChecks =
    assert
      (ipmiSvc.unitConfig.ConditionPathExists or "") == "/dev/ipmi0"
      || throw "prometheus-ipmi-exporter must gate on /dev/ipmi0";
    assert
      (ipmiSvc.serviceConfig.PrivateDevices or true) == false
      || throw "prometheus-ipmi-exporter must set PrivateDevices = false to read /dev/ipmi0";
    assert
      hasElem "/dev/ipmi0 rw" (ipmiSvc.serviceConfig.DeviceAllow or [ ])
      || throw "prometheus-ipmi-exporter must allow /dev/ipmi0 rw";
    assert
      (ipmiSvc.serviceConfig.DynamicUser or true) == false && (ipmiSvc.serviceConfig.User or "") == "root"
      || throw "prometheus-ipmi-exporter must run as root (not DynamicUser) to open /dev/ipmi0";
    true;

  # 3. Telemetry/heartbeat/sync timers must use OnActiveSec (never OnBootSec)
  #    so online switch-to-configuration never triggers synchronous oneshot runs.
  telemetryTimers = [
    "nas-textfile-metrics"
    "nas-sync-k3s-metrics-token"
    "nas-heartbeat"
  ];
  timerChecks = builtins.all (
    name:
    let
      tc = timers.${name}.timerConfig;
    in
    assert tc ? OnActiveSec || throw "${name}.timer must set OnActiveSec";
    assert !(tc ? OnBootSec) || throw "${name}.timer must not use OnBootSec (fires mid-switch)";
    true
  ) telemetryTimers;

  # 4. K3s manifest sync must be decoupled from k3s.service ExecStartPre so
  #    manifest updates hot-reload without restarting k3s.service.
  k3sSvc = svcs.k3s;
  manifestSvc = svcs.nas-k3s-sync-manifests;
  k3sChecks =
    assert
      !(k3sSvc.serviceConfig ? ExecStartPre)
      || throw "k3s.service must not embed manifest sync in ExecStartPre";
    assert
      hasElem "k3s.service" (manifestSvc.before or [ ])
      || throw "nas-k3s-sync-manifests must be ordered before k3s.service";
    assert
      hasElem "nas-k3s-sync-manifests.service" (k3sSvc.wants or [ ])
      && hasElem "nas-k3s-sync-manifests.service" (k3sSvc.after or [ ])
      || throw "k3s.service must want and order after nas-k3s-sync-manifests.service";
    true;

  # 5. Nginx mTLS terminator must gate on cert, key, and pinned CA authority.
  nginxConds = svcs.nginx.unitConfig.ConditionPathExists or [ ];
  nginxChecks =
    assert hasElem site.tls.certificate nginxConds || throw "nginx lacks ConditionPathExists on cert";
    assert hasElem site.tls.certificateKey nginxConds || throw "nginx lacks ConditionPathExists on key";
    assert
      hasElem site.consoleApi.authority nginxConds
      || throw "nginx lacks ConditionPathExists on pinned CA authority";
    true;

  # Pass full smartd ExecStart so Nix retains string context to realize smartd.conf.
  smartdExec = svcs.smartd.serviceConfig.ExecStart;
in
assert awsChecks && credChecks && ipmiChecks && timerChecks && k3sChecks && nginxChecks;
pkgs.runCommand "ahara-nas-unit-wiring"
  {
    nativeBuildInputs = [
      pkgs.gnugrep
      pkgs.gnused
      pkgs.smartmontools
    ];
  }
  ''
    set -euo pipefail
    smartd_exec=${pkgs.lib.escapeShellArg smartdExec}
    smartd_conf=$(printf '%s\n' "$smartd_exec" | sed -n 's/.*--configfile=\([^ ]*\).*/\1/p')
    if [ -z "$smartd_conf" ] || [ ! -r "$smartd_conf" ]; then
      echo "ERROR: could not read smartd.conf from ExecStart: $smartd_exec" >&2
      exit 1
    fi

    # Verify rendered smartd.conf has no duplicate -m / -M exec directives and
    # parses cleanly with smartd without warnings.
    exec_count=$(grep -o -- '-M exec' "$smartd_conf" | wc -l)
    if [ "$exec_count" -ne 1 ]; then
      echo "ERROR: expected exactly 1 '-M exec' in smartd.conf, found $exec_count:" >&2
      cat "$smartd_conf" >&2
      exit 1
    fi

    # smartd exits 17 in build sandbox because no block devices exist; inspect
    # the parser output for any directive warnings or syntax errors.
    smartd_out=$(smartd -q onecheck -c "$smartd_conf" 2>&1 || true)
    if ! printf '%s\n' "$smartd_out" | grep -q "Configuration file .* was parsed"; then
      echo "ERROR: smartd failed to parse $smartd_conf:" >&2
      printf '%s\n' "$smartd_out" >&2
      exit 1
    fi
    if printf '%s\n' "$smartd_out" | grep -Eqi "ignoring previous|syntax error|unknown directive"; then
      echo "ERROR: smartd emitted config warnings for $smartd_conf:" >&2
      printf '%s\n' "$smartd_out" >&2
      exit 1
    fi

    echo "All unit-wiring and smartd.conf checks passed." > "$out"
  ''
