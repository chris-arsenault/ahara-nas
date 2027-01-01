# Pull-based self-deployment for Lane 1 (ahara-nas host OS), matching
# ahara-vpn / ahara-trust / ahara-collector. A timer polls the `release`
# branch, overlays host-local /var/lib/ahara-nas/machine-values.json, builds,
# activates via `switch-to-configuration test`, gates on `nas-health-check`,
# and rolls back automatically on failure.
#
# Application workloads (Lane 2 `sulion` and Lane 3 apps) deploy independently
# via Terraform against K3s and are never coupled to this unit.
{
  site,
  lib,
  pkgs,
  ...
}:
let
  d = site.deployment;
  n = site.network;

  datasetMountChecks = lib.concatMapStringsSep "\n" (
    ds: ''check "${ds.name} mounted" mountpoint -q ${lib.escapeShellArg ds.mountpoint}''
  ) site.storage.datasets;

  healthCheck = pkgs.writeShellApplication {
    name = "nas-health-check";
    runtimeInputs = with pkgs; [
      bash
      coreutils
      curl
      gnugrep
      iproute2
      iputils
      kubectl
      nftables
      postgresql_18
      util-linux
    ];
    text = ''
      fail=0
      failed=""

      settle() {
        local attempts="$1"
        shift
        local i=0
        while [ "$i" -lt "$attempts" ]; do
          if "$@" >/dev/null 2>&1; then
            return 0
          fi
          sleep 1
          i=$((i + 1))
        done
        return 1
      }

      check() {
        local desc="$1"
        shift
        if "$@" >/dev/null 2>&1; then
          echo "ok:   $desc"
        else
          echo "FAIL: $desc"
          failed="''${failed}[$desc] "
          fail=$((fail + 1))
        fi
      }

      check "sshd active" systemctl is-active sshd
      check "${n.interfaceName} has ${n.address}" bash -c "ip -4 addr show ${n.interfaceName} | grep -qF 'inet ${n.address}/'"
      check "default route via ${n.interfaceName}" bash -c "ip route show default | grep -q 'dev ${n.interfaceName}'"
      check "nftables firewall loaded" bash -c "nft list ruleset | grep -q 'nas:ssh-admin'"
      check "gateway reachable" ping -c 1 -W 2 ${n.gatewayIp}

      ${datasetMountChecks}

      settle 15 pg_isready -h 127.0.0.1 -p ${toString site.postgres.port} || true
      check "postgresql 18 ready" pg_isready -h 127.0.0.1 -p ${toString site.postgres.port}
      check "samba-smbd active" systemctl is-active samba-smbd

      settle 15 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.influxdbPort}/ping || true
      check "influxdb2 healthy" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.influxdbPort}/ping
      settle 15 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.victoriametricsPort}/health || true
      check "victoriametrics healthy" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.victoriametricsPort}/health
      settle 15 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.vmagentPort}/health || true
      check "vmagent healthy" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.vmagentPort}/health
      settle 15 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.vmalertPort}/health || true
      check "vmalert healthy" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.vmalertPort}/health
      settle 15 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.alertmanagerPort}/-/healthy || true
      check "alertmanager healthy" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.alertmanagerPort}/-/healthy
      settle 15 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.alertSesBridgePort}/healthz || true
      check "alert-ses-bridge healthy" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.alertSesBridgePort}/healthz
      settle 15 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.consoleApi.backendPort}/api/health || true
      check "nas-console-api healthy" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.consoleApi.backendPort}/api/health
      settle 60 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.lokiPort}/ready || true
      check "loki ready" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.lokiPort}/ready
      settle 60 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.tempoHttpPort}/ready || true
      check "tempo ready" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.tempoHttpPort}/ready
      settle 15 curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.alloyHttpPort}/-/ready || true
      check "alloy ready" curl -sf --connect-timeout 2 http://127.0.0.1:${toString site.observability.alloyHttpPort}/-/ready

      if [ -r ${site.tls.certificate} ] && [ -r ${site.tls.certificateKey} ]; then
        settle 10 curl -skf --connect-timeout 3 https://127.0.0.1/healthz || true
        check "nginx TLS healthy" curl -skf --connect-timeout 3 https://127.0.0.1/healthz
      fi

      settle 120 env KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get --raw=/readyz || true
      check "k3s apiserver ready" env KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get --raw=/readyz

      if [ "$fail" -eq 0 ]; then
        echo "health: all checks ok"
        exit 0
      fi
      echo "health: $fail failing: $failed"
      exit 1
    '';
  };

  updateScript = pkgs.writeShellApplication {
    name = "nas-update";
    runtimeInputs = with pkgs; [
      coreutils
      gawk
      git
      gnugrep
      nix
    ];
    text = ''
      state_dir="''${NAS_UPDATE_STATE_DIR:-/var/lib/nas-update}"
      machine="''${NAS_UPDATE_MACHINE_VALUES:-/var/lib/ahara-nas/machine-values.json}"
      mkdir -p "$state_dir"

      now_epoch() {
        if [ -n "''${NAS_UPDATE_NOW:-}" ]; then
          echo "$NAS_UPDATE_NOW"
        else
          date +%s
        fi
      }

      [ -r "$machine" ] || {
        echo "no $machine on this host; refusing to build placeholder machine facts"
        exit 1
      }

      repo_url="''${NAS_UPDATE_REPO_URL:-${d.repoUrl}}"
      target=$(git ls-remote "$repo_url" "refs/heads/${d.branch}" | awk '{print $1}')
      if [ -z "$target" ]; then
        echo "no ${d.branch} ref published yet; nothing to do"
        exit 0
      fi
      echo "$target" | grep -Eq '^[0-9a-f]{40}$' || {
        echo "refusing non-SHA release ref: $target"
        exit 1
      }

      machine_hash=$(sha256sum "$machine" | cut -c1-16)
      desired="$target-$machine_hash"
      current=$(cat "$state_dir/current" 2>/dev/null || echo none)
      if [ "$desired" = "$current" ]; then
        rm -f "$state_dir/failed"
        exit 0
      fi

      # 2-retry backoff + quarantine: allow 1 initial attempt + 2 retries
      # (5m, then 15m backoff) per release SHA before quarantining that exact
      # release until a new SHA lands on `release` (or an operator removes
      # /var/lib/nas-update/failed).
      failed_file="$state_dir/failed"
      failed_desired=""
      failed_attempts=0
      failed_next_retry=0
      if [ -r "$failed_file" ]; then
        read -r failed_desired failed_attempts failed_next_retry < "$failed_file" || true
      fi

      now_ts=$(now_epoch)
      if [ "$failed_desired" = "$desired" ]; then
        if [ "$failed_attempts" -ge 3 ]; then
          echo "release $desired quarantined after $failed_attempts failed attempts; waiting for a new release (or remove $failed_file to retry)"
          exit 0
        fi
        if [ "$now_ts" -lt "$failed_next_retry" ]; then
          echo "release $desired in retry backoff (attempt $failed_attempts/3; next retry in $((failed_next_retry - now_ts))s)"
          exit 0
        fi
      fi

      echo "building release $target with machine values $machine_hash (current: $current)"
      workdir=$(mktemp -d "''${TMPDIR:-/var/tmp}/nas-update.XXXXXX")
      trap 'rm -rf "$workdir"' EXIT
      git clone --quiet --depth 1 "$repo_url" "$workdir/repo" 2>/dev/null || \
        git clone --quiet "$repo_url" "$workdir/repo"
      git -C "$workdir/repo" fetch --quiet --depth 1 origin "$target"
      git -C "$workdir/repo" -c advice.detachedHead=false checkout --quiet "$target"
      rm -rf "$workdir/repo/.git"
      install -m 0644 "$machine" "$workdir/repo/hosts/nas/machine-values.json"

      if [ -n "''${NAS_UPDATE_BUILD_CMD:-}" ]; then
        next=$("$NAS_UPDATE_BUILD_CMD" "$workdir/repo")
      else
        next=$(nix build --no-link --print-out-paths \
          "path:$workdir/repo#nixosConfigurations.${site.host.name}.config.system.build.toplevel")
      fi
      prev="''${NAS_UPDATE_PREV_SYSTEM:-$(readlink -f /run/current-system)}"

      if [ "$next" = "$prev" ]; then
        rm -f "$failed_file"
        echo "$desired" >"$state_dir/current"
        echo "system unchanged; recorded $desired"
        exit 0
      fi

      record_status() {
        local st="$1" sha="$2" rb="$3" att="$4" quar="$5"
        local ts
        ts=$(now_epoch)
        printf '{"timestamp":%s,"status":"%s","release":"%s","rollbacks":%s,"attempts":%s,"quarantined":%s}\n' \
          "$ts" "$st" "$sha" "$rb" "$att" "$quar" > "$state_dir/status.json"
      }

      rollbacks=0
      if [ -r "$state_dir/rollbacks" ]; then
        rollbacks=$(cat "$state_dir/rollbacks" 2>/dev/null || echo 0)
      fi

      record_failure() {
        local att next_ts status quar
        rollbacks=$((rollbacks + 1))
        echo "$rollbacks" > "$state_dir/rollbacks"
        if [ "$failed_desired" = "$desired" ]; then
          att=$((failed_attempts + 1))
        else
          att=1
        fi
        if [ "$att" -eq 1 ]; then
          next_ts=$(( $(now_epoch) + 300 ))
          status="rolled_back"
          quar=0
          echo "release $desired failed (attempt 1/3); backing off 5m before retry 1"
        elif [ "$att" -eq 2 ]; then
          next_ts=$(( $(now_epoch) + 900 ))
          status="rolled_back"
          quar=0
          echo "release $desired failed (attempt 2/3); backing off 15m before final retry"
        else
          next_ts=0
          status="quarantined"
          quar=1
          echo "release $desired failed (attempt $att/3); quarantining until a new release is published"
        fi
        printf '%s %s %s\n' "$desired" "$att" "$next_ts" > "$failed_file"
        record_status "$status" "$target" "$rollbacks" "$att" "$quar"
      }

      echo "activating $next"
      if ! "$next/bin/switch-to-configuration" test; then
        echo "activation failed; rolling back to $prev"
        record_failure
        "$prev/bin/switch-to-configuration" test
        exit 1
      fi

      if ! "$next/sw/bin/nas-health-check"; then
        echo "health check failed; rolling back to $prev"
        record_failure
        "$prev/bin/switch-to-configuration" test
        exit 1
      fi

      if [ -z "''${NAS_UPDATE_BUILD_CMD:-}" ]; then
        nix-env --profile /nix/var/nix/profiles/system --set "$next"
      fi
      "$next/bin/switch-to-configuration" boot
      rm -f "$failed_file"
      echo "$desired" >"$state_dir/current"
      record_status "ok" "$target" "$rollbacks" 0 0
      echo "deployed $desired"
    '';
  };
in
{
  environment.systemPackages = [ healthCheck ];

  systemd.services.nas-update = {
    description = "Fetch and activate the latest validated ahara-nas release";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    restartIfChanged = false;
    unitConfig.X-StopOnRemoval = false;
    serviceConfig = {
      Type = "oneshot";
      ExecStart = lib.getExe updateScript;
    };
  };

  systemd.timers.nas-update = {
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnBootSec = "3min";
      OnUnitActiveSec = "${toString d.pollIntervalMinutes}min";
      RandomizedDelaySec = "30s";
    };
  };
}
