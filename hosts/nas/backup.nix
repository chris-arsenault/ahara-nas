# Scheduled off-host age-encrypted backups to S3 via AWS Roles Anywhere.
#
# Backs up critical stateful data that cannot be reconstructed from Git:
#   1. PostgreSQL 18 globals (roles/grants) + every non-template database
#      (`pg_dump -Fc`)
#   2. `/mnt/data/sulion/master.key` (irreplaceable Sulion secret broker key)
#   3. App SQLite DBs & local mTLS certs under `/mnt/data/k3s/pvc` (e.g.
#      airwave, legato) using SQLite online `.backup` when present
#
# Security & safety invariants:
#   - Refuses to upload unencrypted archives: requires an age public recipient
#     file at `/var/lib/ahara-nas/backup-age-recipients.txt`. No decryption
#     private key ever lives on the NAS.
#   - Authenticates to AWS via Roles Anywhere (zero static AWS keys).
#   - Guarded by ConditionPathIsMountPoint on the postgres dataset so an
#     unmounted ZFS pool never produces an empty backup.
#   - Emits atomic Prometheus textfile metrics to
#     `/var/lib/node-exporter/textfile/backup.prom` for freshness/failure alerts.
{
  site,
  lib,
  pkgs,
  ...
}:
let
  aws = site.aws;
  id = site.identity;

  inherit
    (import ../../lib/aws-identity.nix {
      inherit pkgs;
      certificate = id.certificate;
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

  backupScript = pkgs.writeShellApplication {
    name = "nas-backup";
    runtimeInputs = with pkgs; [
      age
      awscli2
      coreutils
      curl
      findutils
      gnugrep
      gnutar
      gzip
      postgresql_18
      sqlite
      util-linux
    ];
    text = ''
      set -euo pipefail

      recipients_file="/var/lib/ahara-nas/backup-age-recipients.txt"
      metrics_dir="/var/lib/node-exporter/textfile"
      metrics_file="$metrics_dir/backup.prom"
      state_file="/var/lib/ahara-nas/last-backup.json"
      bucket="${aws.backupsBucket}"
      region="${aws.region}"

      mkdir -p "$metrics_dir" /var/lib/ahara-nas

      start_ts=$(date +%s)
      stamp=$(date -u +%Y-%m-%dT%H%M%SZ)
      day_prefix="daily/$(date -u +%Y-%m-%d)"
      day_of_week=$(date -u +%u) # 7 = Sunday

      write_metrics() {
        local exit_code="$1"
        local size_bytes="$2"
        local duration="$3"
        local success_ts="$4"
        local tmp="$metrics_file.tmp.$$"
        {
          echo "# HELP nas_backup_last_attempt_timestamp_seconds Unix timestamp of last backup attempt."
          echo "# TYPE nas_backup_last_attempt_timestamp_seconds gauge"
          echo "nas_backup_last_attempt_timestamp_seconds $start_ts"
          echo "# HELP nas_backup_last_exit_code Exit code of the last backup run (0 = ok)."
          echo "# TYPE nas_backup_last_exit_code gauge"
          echo "nas_backup_last_exit_code $exit_code"
          echo "# HELP nas_backup_duration_seconds Duration of the last backup run."
          echo "# TYPE nas_backup_duration_seconds gauge"
          echo "nas_backup_duration_seconds $duration"
          echo "# HELP nas_backup_size_bytes Total encrypted bytes uploaded in last backup."
          echo "# TYPE nas_backup_size_bytes gauge"
          echo "nas_backup_size_bytes $size_bytes"
          if [ -n "$success_ts" ]; then
            echo "# HELP nas_backup_last_success_timestamp_seconds Unix timestamp of last successful backup."
            echo "# TYPE nas_backup_last_success_timestamp_seconds gauge"
            echo "nas_backup_last_success_timestamp_seconds $success_ts"
          fi
        } > "$tmp"
        mv -f "$tmp" "$metrics_file"
      }

      prev_success_ts=""
      if [ -r "$metrics_file" ]; then
        prev_success_ts=$(awk '/^nas_backup_last_success_timestamp_seconds / {print $2}' "$metrics_file" || true)
      fi

      workdir=$(mktemp -d /var/tmp/nas-backup.XXXXXX)
      cleanup() {
        rm -rf "$workdir"
      }
      trap cleanup EXIT

      fail_and_record() {
        local code="$1"
        local msg="$2"
        local end_ts dur
        end_ts=$(date +%s)
        dur=$((end_ts - start_ts))
        echo "nas-backup: ERROR: $msg" >&2
        write_metrics "$code" 0 "$dur" "$prev_success_ts"
        printf '{"timestamp":%s,"status":"failed","exit_code":%s,"message":"%s"}\n' \
          "$end_ts" "$code" "$msg" > "$state_file"
        exit "$code"
      }

      # Sync the public age encryption recipient (`age1...`) from ahara-trust
      # over mTLS using this appliance's enrolled machine identity. The matching
      # private decryption key stays on ahara-trust (backed up to S3 by
      # trust-secret-backup) and never enters ahara-nas.
      id_ca="${id.authority}"
      id_cert="${id.certificate}"
      id_key=""
      if [ -n "''${CREDENTIALS_DIRECTORY:-}" ] && [ -r "$CREDENTIALS_DIRECTORY/ahara-identity-key" ]; then
        id_key="$CREDENTIALS_DIRECTORY/ahara-identity-key"
      elif [ -r "${id.key}" ]; then
        id_key="${id.key}"
      fi
      if [ -z "''${NAS_BACKUP_SKIP_TRUST_FETCH:-}" ] && [ -r "$id_ca" ] && [ -r "$id_cert" ] && [ -n "$id_key" ]; then
        fetched_pub=$(curl -sf --max-time 10 \
          --cacert "$id_ca" --cert "$id_cert" --key "$id_key" \
          "${site.tls.authorityUrl}/secrets/nas-backup-age-recipient" 2>/dev/null | tr -d '\r' || true)
        if printf '%s\n' "$fetched_pub" | grep -Eq '^age1[0-9a-z]+$'; then
          tmp_recip="$recipients_file.tmp.$$"
          printf '%s\n' "$fetched_pub" > "$tmp_recip"
          chmod 0644 "$tmp_recip"
          mv -f "$tmp_recip" "$recipients_file"
        else
          echo "nas-backup: warning: could not fetch valid age recipient from ahara-trust; using cached $recipients_file if present" >&2
        fi
      fi

      if [ ! -s "$recipients_file" ]; then
        fail_and_record 2 "missing age public recipients file $recipients_file (refusing unencrypted backup)"
      fi

      mountpoint -q "${site.storage.mounts.postgres}" || \
        fail_and_record 3 "postgres dataset ${site.storage.mounts.postgres} is not mounted"

      stage="$workdir/stage"
      out="$workdir/out"
      mkdir -p "$stage/postgres" "$stage/state" "$out"

      # 1. PostgreSQL 18 globals + every non-template database
      echo "nas-backup: dumping PostgreSQL 18 globals and databases..."
      runuser -u postgres -- pg_dumpall --globals-only > "$stage/postgres/globals.sql"
      dbs=$(runuser -u postgres -- psql -At -c "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname;")
      for db in $dbs; do
        echo "nas-backup: dumping database $db"
        runuser -u postgres -- pg_dump -Fc "$db" > "$stage/postgres/$db.dump"
      done

      # 2. Sulion secret broker master key
      if [ -r "${site.storage.mounts.sulion}/master.key" ]; then
        install -m 0600 "${site.storage.mounts.sulion}/master.key" "$stage/state/sulion-master.key"
      fi

      # 3. Critical app SQLite DBs & local certs under /mnt/data/k3s/pvc (if present)
      if mountpoint -q "${site.storage.mounts.k3sPvc}"; then
        while IFS= read -r -d "" dbfile; do
          rel="''${dbfile#${site.storage.mounts.k3sPvc}/}"
          dest="$stage/state/pvc/$rel"
          mkdir -p "$(dirname "$dest")"
          sqlite3 "$dbfile" ".timeout 5000" ".backup '$dest'" || cp -p "$dbfile" "$dest"
        done < <(find "${site.storage.mounts.k3sPvc}" -maxdepth 4 -type f \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \) -print0 2>/dev/null)

        if [ -d "${site.storage.mounts.k3sPvc}/legato/config" ]; then
          mkdir -p "$stage/state/pvc/legato"
          cp -a "${site.storage.mounts.k3sPvc}/legato/config" "$stage/state/pvc/legato/config"
        fi
      fi

      # 4. Pack & encrypt with age (streamed tar.gz -> age)
      archive="$out/nas-backup-$stamp.tar.gz.age"
      tar -czf - -C "$stage" . | age -R "$recipients_file" -o "$archive"

      # Verify ciphertext header and non-zero size (avoid SIGPIPE under pipefail)
      header=$(head -c 21 "$archive" 2>/dev/null || true)
      if [ ! -s "$archive" ] || [ "$header" != "age-encryption.org/v1" ]; then
        fail_and_record 4 "encrypted archive verification failed"
      fi

      size_bytes=$(stat -c %s "$archive")
      (cd "$out" && sha256sum "$(basename "$archive")" > "SHA256SUMS-$stamp.txt")

      # 5. Upload to S3 (daily + Sunday weekly copy)
      aws_bin="''${NAS_BACKUP_AWS_BIN:-aws}"
      echo "nas-backup: uploading $size_bytes bytes to s3://$bucket/$day_prefix/"
      "$aws_bin" s3 cp "$archive" "s3://$bucket/$day_prefix/$(basename "$archive")" --region "$region" --only-show-errors
      "$aws_bin" s3 cp "$out/SHA256SUMS-$stamp.txt" "s3://$bucket/$day_prefix/SHA256SUMS-$stamp.txt" --region "$region" --only-show-errors

      if [ "$day_of_week" = "7" ]; then
        week_prefix="weekly/$(date -u +%Y-W%V)"
        "$aws_bin" s3 cp "$archive" "s3://$bucket/$week_prefix/$(basename "$archive")" --region "$region" --only-show-errors
        "$aws_bin" s3 cp "$out/SHA256SUMS-$stamp.txt" "s3://$bucket/$week_prefix/SHA256SUMS-$stamp.txt" --region "$region" --only-show-errors
      fi

      end_ts=$(date +%s)
      dur=$((end_ts - start_ts))
      write_metrics 0 "$size_bytes" "$dur" "$end_ts"
      printf '{"timestamp":%s,"status":"ok","exit_code":0,"duration_seconds":%s,"size_bytes":%s,"s3_key":"%s/%s"}\n' \
        "$end_ts" "$dur" "$size_bytes" "$day_prefix" "$(basename "$archive")" > "$state_file"
      echo "nas-backup: completed in ''${dur}s ($size_bytes bytes)"
    '';
  };
in
{
  environment.systemPackages = [ backupScript ];

  systemd.services.nas-backup = {
    description = "Encrypted off-host S3 backup of PostgreSQL 18 and critical NAS state";
    after = [
      "network-online.target"
      "postgresql.service"
      "zfs-mount.service"
    ];
    wants = [ "network-online.target" ];
    unitConfig = {
      ConditionPathIsMountPoint = site.storage.mounts.postgres;
      ConditionPathExists = id.certificate;
    };
    serviceConfig = {
      Type = "oneshot";
      ExecStart = lib.getExe backupScript;
      Environment = [
        "HOME=/tmp"
        "AWS_CONFIG_FILE=${awsConfig}"
      ];
      Path = [ pkgs.bash ];
      LoadCredential = [ "ahara-identity-key:${id.key}" ];
      # Root needed for runuser -u postgres and reading root-only master.key
      PrivateTmp = true;
      NoNewPrivileges = true;
    };
  };

  systemd.timers.nas-backup = {
    description = "Daily encrypted off-host S3 backup timer";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnCalendar = "*-*-* 03:30:00 UTC";
      Persistent = true;
      RandomizedDelaySec = "15m";
    };
  };
}
