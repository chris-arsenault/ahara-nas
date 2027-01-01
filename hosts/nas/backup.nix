# Unified, bandwidth-capped off-host backup system for ahara-nas.
#
# Uses a single content-addressed, client-encrypted restic repository in the
# Terraform-managed SSE-KMS S3 bucket (`ahara-nas-backups-<account>/restic`):
#   - Auth: IAM Roles Anywhere (zero static AWS keys on disk)
#   - Encryption: repo password managed by ahara-trust (`nas-backup-restic-password`),
#     backed up in trust-secret-backup and fetched at runtime over mTLS into a
#     private tmpfile (never persisted to the NAS disk)
#   - Bandwidth: hard-capped at 10 Mbps (--limit-upload 1250 KiB/s) + global
#     flock serialization so concurrent targets never stack bandwidth or collide
#     on restic repo locks
#
# Targets & cadences:
#   - obs-loki    : every 6h  (highest rate — catastrophic-failure forensics)
#   - pg-broker   : every 3d  (sulion_broker DB + master.key)
#   - pg-quality  : weekly    (ahara_engineering_quality DB, pruned)
#   - obs-metrics : weekly    (VictoriaMetrics hot snapshot + InfluxDB sensors-long)
#   - ops-meta    : weekly    (ZFS pool/dataset layout & properties, machine-values, K3s inventory)
#   - music       : weekly    (/mnt/data/shares/music incremental; 12h timeout for 1st seed)
#   - prune       : weekly    (restic forget --prune with per-tag retention policies)
{
  site,
  lib,
  pkgs,
  ...
}:
let
  aws = site.aws;
  id = site.identity;
  obs = site.observability;
  pool = site.storage.poolName;
  obsDir = site.storage.mounts.observability;
  musicDir = "/mnt/data/shares/music";
  stateDir = "/var/lib/ahara-nas/backups";
  topoJson = pkgs.writeText "nas-topology-backup.json" (builtins.readFile ./topology.json);

  inherit
    (import ../../lib/aws-identity.nix {
      inherit pkgs;
      certificate = id.certificate;
      keyPath = id.key;
      inherit (aws)
        trustAnchorArn
        profileArn
        entryRoleArn
        roleArn
        region
        ;
      sessionName = "ahara-nas-backup";
    })
    awsConfig
    ;

  backupCli = pkgs.writeShellApplication {
    name = "nas-backup";
    runtimeInputs = with pkgs; [
      awscli2
      coreutils
      curl
      gawk
      gnugrep
      influxdb2-cli
      jq
      kubectl
      postgresql_18
      restic
      util-linux
      zfs
    ];
    text = ''
      set -euo pipefail

      STATE_DIR="''${NAS_BACKUP_STATE_DIR:-${stateDir}}"
      LOCK_FILE="''${NAS_BACKUP_LOCK_FILE:-/run/nas-backup.lock}"
      LIMIT_UPLOAD="''${NAS_BACKUP_LIMIT_UPLOAD_KIB:-1250}"
      REPO="''${RESTIC_REPOSITORY:-s3:https://s3.${aws.region}.amazonaws.com/${aws.backupsBucket}/restic}"
      TRUST_SECRET_URL="''${NAS_BACKUP_PASSWORD_URL:-${site.tls.authorityUrl}/secrets/nas-backup-restic-password}"
      CERT_PATH="''${NAS_BACKUP_IDENTITY_CERT:-${id.certificate}}"
      KEY_PATH="''${NAS_BACKUP_IDENTITY_KEY:-''${CREDENTIALS_DIRECTORY:+''${CREDENTIALS_DIRECTORY}/ahara-identity-key}}"
      [ -n "$KEY_PATH" ] || KEY_PATH="${id.key}"
      CA_PATH="''${NAS_BACKUP_AUTHORITY_CA:-${id.authority}}"
      VM_URL="''${NAS_VM_URL:-http://127.0.0.1:${toString obs.victoriametricsPort}}"
      OBS_DIR="''${NAS_OBS_DIR:-${obsDir}}"
      MUSIC_DIR="''${NAS_MUSIC_DIR:-${musicDir}}"
      POOL="''${NAS_ZFS_POOL:-${pool}}"

      export RESTIC_REPOSITORY="$REPO"
      export RESTIC_CACHE_DIR="''${RESTIC_CACHE_DIR:-/var/cache/nas-backup-restic}"
      export HOME="''${HOME:-/tmp}"
      if [ -z "''${AWS_CONFIG_FILE:-}" ] && [ -f "${awsConfig}" ]; then
        export AWS_CONFIG_FILE="${awsConfig}"
      fi

      mkdir -p "$STATE_DIR" "$RESTIC_CACHE_DIR"

      usage() {
        cat >&2 <<'EOF'
      Usage:
        nas-backup run <obs-loki|pg-broker|pg-quality|obs-metrics|ops-meta|music|all>
        nas-backup forget
        nas-backup snapshots [target]
        nas-backup status
      EOF
        exit 2
      }

      TMP_WORK=""
      VM_SNAPSHOT_NAME=""
      cleanup() {
        if [ -n "$VM_SNAPSHOT_NAME" ]; then
          curl -sf --max-time 15 -X POST "$VM_URL/snapshot/delete?snapshot=$VM_SNAPSHOT_NAME" >/dev/null 2>&1 || true
          VM_SNAPSHOT_NAME=""
        fi
        if [ -n "$TMP_WORK" ] && [ -d "$TMP_WORK" ]; then
          rm -rf "$TMP_WORK"
        fi
      }
      trap cleanup EXIT

      ensure_password_file() {
        if [ -n "''${RESTIC_PASSWORD_FILE:-}" ] && [ -r "$RESTIC_PASSWORD_FILE" ]; then
          return 0
        fi
        TMP_WORK="$(mktemp -d)"
        chmod 0700 "$TMP_WORK"
        local pw_file="$TMP_WORK/restic.pw"
        if [ ! -r "$CERT_PATH" ] || [ ! -r "$KEY_PATH" ] || [ ! -r "$CA_PATH" ]; then
          echo "ERROR: machine identity cert/key/CA missing; cannot fetch nas-backup-restic-password from ahara-trust" >&2
          return 1
        fi
        curl -sf --max-time 15 \
          --cacert "$CA_PATH" \
          --cert "$CERT_PATH" \
          --key "$KEY_PATH" \
          "$TRUST_SECRET_URL" > "$pw_file"
        if [ ! -s "$pw_file" ]; then
          echo "ERROR: empty nas-backup-restic-password received from ahara-trust" >&2
          return 1
        fi
        chmod 0600 "$pw_file"
        export RESTIC_PASSWORD_FILE="$pw_file"
      }

      ensure_aws_credentials() {
        case "$RESTIC_REPOSITORY" in
          s3:*)
            if [ -n "''${AWS_ACCESS_KEY_ID:-}" ] && [ -n "''${AWS_SECRET_ACCESS_KEY:-}" ] && [ "''${1:-}" != "--force" ]; then
              return 0
            fi
            local creds_env
            creds_env="$(aws configure export-credentials --format env-no-export)"
            while IFS='=' read -r k v; do
              case "$k" in
                AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)
                  export "$k=$v"
                  ;;
              esac
            done <<< "$creds_env"
            if [ -z "''${AWS_ACCESS_KEY_ID:-}" ] || [ -z "''${AWS_SECRET_ACCESS_KEY:-}" ]; then
              echo "ERROR: aws configure export-credentials did not return AWS credentials" >&2
              return 1
            fi
            ;;
        esac
      }

      ensure_repo_initialized() {
        ensure_aws_credentials
        if ! restic snapshots --latest 1 >/dev/null 2>&1; then
          echo "nas-backup: initializing restic repository $RESTIC_REPOSITORY"
          restic init
        fi
      }

      write_state() {
        local target="$1" status="$2" rc="$3" dur="$4" snap_id="$5" added="$6" total="$7" count="$8" msg="$9"
        local now prev_success last_success state_file tmp_file
        now="$(date +%s)"
        state_file="$STATE_DIR/$target.json"
        prev_success=0
        if [ -f "$state_file" ]; then
          prev_success="$(jq -r '.last_success_timestamp // 0' "$state_file" 2>/dev/null || echo 0)"
        fi
        if [ "$rc" -eq 0 ]; then
          last_success="$now"
        else
          last_success="$prev_success"
        fi
        tmp_file="$state_file.tmp.$$"
        jq -n \
          --arg target "$target" \
          --arg status "$status" \
          --arg snap_id "$snap_id" \
          --arg msg "$msg" \
          --argjson ts "$now" \
          --argjson last_success "$last_success" \
          --argjson rc "$rc" \
          --argjson dur "$dur" \
          --argjson added "$added" \
          --argjson total "$total" \
          --argjson count "$count" \
          '{
            target: $target,
            timestamp: $ts,
            last_success_timestamp: $last_success,
            status: $status,
            exit_code: $rc,
            duration_seconds: $dur,
            snapshot_id: $snap_id,
            data_added_bytes: $added,
            total_bytes: $total,
            snapshot_count: $count,
            message: $msg
          }' > "$tmp_file"
        mv -f "$tmp_file" "$state_file"
      }

      parse_restic_summary() {
        local json_file="$1"
        jq -r 'select(.message_type == "summary") | [(.snapshot_id // ""), (.data_added // 0), (.total_bytes_processed // 0)] | @tsv' "$json_file" | tail -n 1
      }

      count_snapshots() {
        local tag="$1"
        restic snapshots --tag "$tag" --json 2>/dev/null | jq 'length' 2>/dev/null || echo 0
      }

      run_restic_dir() {
        local target="$1" dir="$2"
        local out_json="$TMP_WORK/restic-$target.jsonl"
        local attempt=1 max_attempts=12 rc=0 t0 t1 elapsed
        while [ "$attempt" -le "$max_attempts" ]; do
          t0="$(date +%s)"
          set +e
          restic backup \
            --tag "$target" \
            --host "${site.host.name}" \
            --limit-upload "$LIMIT_UPLOAD" \
            --json \
            "$dir" > "$out_json"
          rc=$?
          set -e
          if [ "$rc" -eq 0 ]; then
            parse_restic_summary "$out_json"
            return 0
          fi
          t1="$(date +%s)"
          elapsed=$((t1 - t0))
          # If an initial multi-hour seed (e.g., music at 10 Mbps) outlives a 1h
          # STS session token, refresh Roles Anywhere credentials and resume.
          if [ "$elapsed" -ge 2400 ] && [ "$attempt" -lt "$max_attempts" ]; then
            case "$RESTIC_REPOSITORY" in
              s3:*)
                echo "nas-backup[$target]: refreshing STS credentials after ''${elapsed}s (attempt $((attempt + 1))/$max_attempts)" >&2
                ensure_aws_credentials --force || return "$rc"
                attempt=$((attempt + 1))
                continue
                ;;
            esac
          fi
          return "$rc"
        done
        return "$rc"
      }

      run_target_locked() {
        local target="$1"
        local start_ts end_ts dur rc=0 snap_id="" added=0 total=0 count=0 msg="ok" summary=""
        start_ts="$(date +%s)"

        if [ -z "$TMP_WORK" ] || [ ! -d "$TMP_WORK" ]; then
          TMP_WORK="$(mktemp -d)"
          chmod 0700 "$TMP_WORK"
        fi

        local stage="$TMP_WORK/stage-$target"
        mkdir -p "$stage"
        chmod 0700 "$stage"

        set +e
        case "$target" in
          obs-loki)
            if [ ! -d "$OBS_DIR/loki" ]; then
              rc=1; msg="Loki directory $OBS_DIR/loki missing"
            else
              summary="$(run_restic_dir "$target" "$OBS_DIR/loki")"
              rc=$?
            fi
            ;;
          pg-broker)
            if ! pg_isready -h 127.0.0.1 -p ${toString site.postgres.port} >/dev/null 2>&1; then
              rc=1; msg="PostgreSQL not ready"
            else
              if runuser -u postgres -- pg_dump --format=plain --no-password sulion_broker > "$stage/sulion_broker.sql"; then
                if [ -r /var/lib/sulion-broker/master.key ]; then
                  install -m 0600 /var/lib/sulion-broker/master.key "$stage/sulion-broker-master.key"
                fi
                summary="$(run_restic_dir "$target" "$stage")"
                rc=$?
              else
                rc=1; msg="pg_dump sulion_broker failed"
              fi
            fi
            ;;
          pg-quality)
            if ! pg_isready -h 127.0.0.1 -p ${toString site.postgres.port} >/dev/null 2>&1; then
              rc=1; msg="PostgreSQL not ready"
            else
              if runuser -u postgres -- pg_dump --format=plain --no-password ahara_engineering_quality > "$stage/ahara_engineering_quality.sql"; then
                summary="$(run_restic_dir "$target" "$stage")"
                rc=$?
              else
                rc=1; msg="pg_dump ahara_engineering_quality failed"
              fi
            fi
            ;;
          obs-metrics)
            mkdir -p "$stage/victoriametrics" "$stage/influxdb"
            local snap_resp
            snap_resp="$(curl -sf --max-time 30 -X POST "$VM_URL/snapshot/create" || true)"
            VM_SNAPSHOT_NAME="$(printf '%s' "$snap_resp" | jq -r '.snapshot // empty' 2>/dev/null || true)"
            if [ -n "$VM_SNAPSHOT_NAME" ] && [ -d "$OBS_DIR/victoriametrics/snapshots/$VM_SNAPSHOT_NAME" ]; then
              ln -s "$OBS_DIR/victoriametrics/snapshots/$VM_SNAPSHOT_NAME" "$stage/victoriametrics/snapshot"
            else
              rc=1; msg="VictoriaMetrics /snapshot/create failed"
            fi

            if [ "$rc" -eq 0 ] && [ -f "$OBS_DIR/influxdb-config/influx-configs" ]; then
              INFLUX_CONFIGS_PATH="$OBS_DIR/influxdb-config/influx-configs" \
                influx backup --bucket sensors-long "$stage/influxdb/sensors-long" >/dev/null 2>&1 \
                || msg="VM backed up; influx sensors-long skipped"
            fi

            if [ "$rc" -eq 0 ]; then
              local out_json="$TMP_WORK/restic-$target.jsonl"
              local backup_paths=()
              backup_paths+=("$OBS_DIR/victoriametrics/snapshots/$VM_SNAPSHOT_NAME")
              if [ -d "$stage/influxdb/sensors-long" ] && [ "$(ls -A "$stage/influxdb/sensors-long" 2>/dev/null)" ]; then
                backup_paths+=("$stage/influxdb/sensors-long")
              fi
              restic backup \
                --tag "$target" \
                --host "${site.host.name}" \
                --limit-upload "$LIMIT_UPLOAD" \
                --json \
                "''${backup_paths[@]}" > "$out_json"
              rc=$?
              if [ "$rc" -eq 0 ]; then
                summary="$(parse_restic_summary "$out_json")"
              fi
            fi
            if [ -n "$VM_SNAPSHOT_NAME" ]; then
              curl -sf --max-time 15 -X POST "$VM_URL/snapshot/delete?snapshot=$VM_SNAPSHOT_NAME" >/dev/null 2>&1 || true
              VM_SNAPSHOT_NAME=""
            fi
            ;;
          ops-meta)
            zpool status -p > "$stage/zpool-status.txt" 2>&1 || true
            zpool get all > "$stage/zpool-properties.txt" 2>&1 || true
            zfs list -H -p -t all -o name,type,used,refer,avail,mountpoint > "$stage/zfs-list.tsv" 2>&1 || true
            zfs get -r all "$POOL" > "$stage/zfs-properties.txt" 2>&1 || true
            cp -f "${topoJson}" "$stage/topology.json"
            [ -r /etc/ahara-nas/machine-values.json ] && cp -f /etc/ahara-nas/machine-values.json "$stage/machine-values.json"
            [ -r /var/lib/nas-update/status.json ] && cp -f /var/lib/nas-update/status.json "$stage/nas-update-status.json"
            if [ -r /etc/rancher/k3s/k3s.yaml ]; then
              KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get ns,deploy,sts,ds,pvc -A -o wide > "$stage/k3s-inventory.txt" 2>&1 || true
            fi
            summary="$(run_restic_dir "$target" "$stage")"
            rc=$?
            ;;
          music)
            if [ ! -d "$MUSIC_DIR" ]; then
              rc=1; msg="Music directory $MUSIC_DIR missing"
            else
              summary="$(run_restic_dir "$target" "$MUSIC_DIR")"
              rc=$?
            fi
            ;;
          *)
            echo "Unknown backup target: $target" >&2
            exit 2
            ;;
        esac
        set -e

        if [ "$rc" -eq 0 ] && [ -n "$summary" ]; then
          IFS=$'\t' read -r snap_id added total <<< "$summary"
          count="$(count_snapshots "$target")"
        elif [ "$rc" -ne 0 ] && [ "$msg" = "ok" ]; then
          msg="restic backup exited $rc"
        fi

        end_ts="$(date +%s)"
        dur=$((end_ts - start_ts))
        local st="ok"
        [ "$rc" -eq 0 ] || st="error"
        write_state "$target" "$st" "$rc" "$dur" "$snap_id" "''${added:-0}" "''${total:-0}" "''${count:-0}" "$msg"
        echo "nas-backup[$target]: status=$st exit=$rc duration=''${dur}s added=''${added:-0}B total=''${total:-0}B snapshots=''${count:-0} ($msg)"
        return "$rc"
      }

      run_forget_locked() {
        restic forget --tag obs-loki    --keep-last 28 --keep-daily 30 --keep-monthly 3
        restic forget --tag pg-broker   --keep-last 8  --keep-weekly 4 --keep-monthly 3
        restic forget --tag pg-quality  --keep-weekly 4 --keep-monthly 3
        restic forget --tag obs-metrics --keep-weekly 4 --keep-monthly 3
        restic forget --tag ops-meta    --keep-weekly 4 --keep-monthly 6
        restic forget --tag music       --keep-weekly 4 --keep-monthly 3
        restic prune --limit-upload "$LIMIT_UPLOAD"
        echo "nas-backup[prune]: retention policies applied and repository pruned"
      }

      cmd="''${1:-}"
      case "$cmd" in
        status)
          jq -s '.' "$STATE_DIR"/*.json 2>/dev/null || echo "[]"
          ;;
        snapshots)
          ensure_password_file
          ensure_aws_credentials
          if [ -n "''${2:-}" ]; then
            restic snapshots --tag "$2"
          else
            restic snapshots
          fi
          ;;
        forget)
          exec 9>"$LOCK_FILE"
          flock -w 43200 9
          ensure_password_file
          ensure_repo_initialized
          run_forget_locked
          ;;
        run)
          target="''${2:-}"
          [ -n "$target" ] || usage
          exec 9>"$LOCK_FILE"
          flock -w 43200 9
          ensure_password_file
          ensure_repo_initialized
          if [ "$target" = "all" ]; then
            overall=0
            for t in obs-loki pg-broker pg-quality obs-metrics ops-meta music; do
              run_target_locked "$t" || overall=1
            done
            exit "$overall"
          else
            run_target_locked "$target"
          fi
          ;;
        *)
          usage
          ;;
      esac
    '';
  };

  mkBackupUnit =
    {
      target,
      description,
      onCalendar,
      randomizedDelay ? "15m",
      timeout ? "2h",
      mountGuard ? null,
    }:
    {
      service = {
        inherit description;
        after = [
          "network-online.target"
          "zfs-mount.service"
          "zfs-ensure-datasets.service"
        ];
        wants = [ "network-online.target" ];
        unitConfig = {
          ConditionPathExists = id.certificate;
        }
        // lib.optionalAttrs (mountGuard != null) {
          ConditionPathIsMountPoint = mountGuard;
        };
        path = [ pkgs.bash ];
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${lib.getExe backupCli} run ${target}";
          TimeoutStartSec = timeout;
          Nice = 10;
          IOSchedulingClass = "idle";
          Environment = [
            "HOME=/tmp"
            "AWS_CONFIG_FILE=${awsConfig}"
          ];
          LoadCredential = [ "ahara-identity-key:${id.key}" ];
          PrivateTmp = true;
          NoNewPrivileges = true;
        };
      };
      timer = {
        description = "Schedule for ${description}";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnCalendar = onCalendar;
          Persistent = true;
          RandomizedDelaySec = randomizedDelay;
        };
      };
    };

  targets = {
    obs-loki = mkBackupUnit {
      target = "obs-loki";
      description = "NAS Backup: Loki logs (6h incremental, 10 Mbps cap)";
      onCalendar = "*-*-* 00,06,12,18:15:00";
      randomizedDelay = "5m";
      timeout = "1h";
      mountGuard = obsDir;
    };
    pg-broker = mkBackupUnit {
      target = "pg-broker";
      description = "NAS Backup: sulion_broker DB & master.key (3d, 10 Mbps cap)";
      onCalendar = "*-*-1,4,7,10,13,16,19,22,25,28 03:00:00";
      randomizedDelay = "15m";
      timeout = "30m";
      mountGuard = site.storage.mounts.postgres;
    };
    pg-quality = mkBackupUnit {
      target = "pg-quality";
      description = "NAS Backup: ahara_engineering_quality DB (weekly, 10 Mbps cap)";
      onCalendar = "Sun *-*-* 03:15:00";
      randomizedDelay = "15m";
      timeout = "2h";
      mountGuard = site.storage.mounts.postgres;
    };
    obs-metrics = mkBackupUnit {
      target = "obs-metrics";
      description = "NAS Backup: VictoriaMetrics snapshot & InfluxDB sensors-long (weekly, 10 Mbps cap)";
      onCalendar = "Sun *-*-* 03:45:00";
      randomizedDelay = "15m";
      timeout = "3h";
      mountGuard = obsDir;
    };
    ops-meta = mkBackupUnit {
      target = "ops-meta";
      description = "NAS Backup: ZFS layout, machine-values & K3s inventory (weekly, 10 Mbps cap)";
      onCalendar = "Sun *-*-* 04:00:00";
      randomizedDelay = "15m";
      timeout = "30m";
    };
    music = mkBackupUnit {
      target = "music";
      description = "NAS Backup: Music share incremental (weekly, 10 Mbps cap)";
      onCalendar = "Sat *-*-* 02:00:00";
      randomizedDelay = "15m";
      timeout = "12h";
      mountGuard = musicDir;
    };
  };
in
{
  environment.systemPackages = [
    backupCli
    pkgs.restic
  ];

  systemd.tmpfiles.rules = [
    "d ${stateDir} 0750 root root -"
    "d /var/cache/nas-backup-restic 0700 root root -"
  ];

  systemd.services =
    (lib.mapAttrs' (name: t: lib.nameValuePair "nas-backup-${name}" t.service) targets)
    // {
      nas-backup-prune = {
        description = "NAS Backup: Apply restic retention policies & prune repository";
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        unitConfig.ConditionPathExists = id.certificate;
        path = [ pkgs.bash ];
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${lib.getExe backupCli} forget";
          TimeoutStartSec = "2h";
          Nice = 10;
          IOSchedulingClass = "idle";
          Environment = [
            "HOME=/tmp"
            "AWS_CONFIG_FILE=${awsConfig}"
          ];
          LoadCredential = [ "ahara-identity-key:${id.key}" ];
          PrivateTmp = true;
          NoNewPrivileges = true;
        };
      };
    };

  systemd.timers =
    (lib.mapAttrs' (name: t: lib.nameValuePair "nas-backup-${name}" t.timer) targets)
    // {
      nas-backup-prune = {
        description = "Schedule for weekly restic retention & prune";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnCalendar = "Mon *-*-* 05:00:00";
          Persistent = true;
          RandomizedDelaySec = "30m";
        };
      };
    };
}
