# Supermicro Cutover & Recovery Independence Runbook

This runbook documents what breaks when `192.168.66.3` powers off, how to make
recovery independent of the machine being rebuilt, and the two-way cutover
procedure using a **temporary writable EC2 stock PostgreSQL 18 host**.

---

## 1. Power-Off Blast Radius (`192.168.66.3` Offline)

### Stays Online (Independent of Supermicro)
- **LAN DNS & DHCP**: `dnsmasq` runs on the `ahara-vpn` NixOS gateway (`192.168.66.1` / `192.168.60.2`, ADR-0005). Explicit names (`gateway`, `router`, `devbox`, `collector`, `trust`, `manage`) and external Quad9 forwarding survive.
- **WireGuard VPN**: `ahara-vpn` <-> `wg.ahara.io` stays up.
- **Private CA, ACME & Operator Console**: `ahara-trust` (`192.168.67.2`, `trust.local.ahara.io:8443`, `manage.local.ahara.io:443`) stays up.
- **IoT Collector**: `ahara-collector` (`192.168.30.2`) keeps running and spools sensor readings locally.
- **Git & Devbox Repos**: GitHub (`github.com/chris-arsenault/*`) and `/home/sulion/repos` on `sulion-enclave` (`192.168.66.4`) stay intact; Nix closures can be built or fetched from `cache.nixos.org` independently.
- **AWS Cloud Workloads & Shared RDS**: ALB, Cognito, CloudFront/S3 sites, Lambdas, and `ahara-shared` RDS (PG 16) stay up.

### Goes Offline (Hard Dependencies on `192.168.66.3`)
1. **Sulion Control Plane & Agent Secret Broker**:
   - `sulion.services.ahara.io` (`:30080`) and node control/broker/retrieval (`192.168.66.3:30081`) go down.
   - `with-cred` (`sulion-broker`) is the secrets manager for agents on `sulion-enclave` (mostly regenerable API keys or values already in SSM). It is important for agent operations on the devbox, but **not** a critical Ahara infrastructure dependency (`ahara-trust` handles machine identities and SSH).
2. **Shared PostgreSQL 18 (`:5432`)**: Stops `sulion`, `sulion_broker`, `harbor`, and `ci-ingest` (`ahara_engineering_quality`).
3. **All 10 TrueNAS Workloads**: `ahara-observability`, `sulion`, `airwave`, `legato`, `house-sensors`, `harbor`, `vellum-and-vector` LAN editor, `antropy`, `nas-falkordb`, `nas-text-embeddings-inference`.
4. **AWS -> TrueNAS Telemetry & CI Deploys**: Reverse-proxy Alloy drops telemetry after buffering (CloudWatch Logs continue unaffected); `ci-ingest`, `grafana-dashboard-*`, `db-migrate-truenas`, and `komodo-proxy` fail while TrueNAS is down.
5. **Wildcard `*.local.ahara.io` (NPM)**: Any internal hostname served only by NPM is offline.

### Pre-Rebuild Recovery-Independence Checklist
Before powering off or erasing the Supermicro, verify **all** of these from an operator workstation (using standard AWS/GitHub/ahara-trust access rather than `sulion-enclave` agent tooling):
- [ ] Direct AWS CLI/console and GitHub access work from the operator workstation.
- [ ] The `age` private decryption key for backup archives is stored off the Supermicro (password manager / hardware backup / AWS Secrets Manager) and tested on a second machine.
- [ ] `/mnt/apps/apps/sulion-broker/master.key` is backed up encrypted off-host and checksum-verified (convenience to avoid re-registering agent keys after restore).
- [ ] `ahara-trust` secret backup status is reviewed (`secretBackup.enable` is currently `false` in `ahara-trust/hosts/trust/topology.json` — verify `ahara-trust` recovery independence separately).
- [ ] NixOS 26.05 minimal x86_64 ISO boot media (or Supermicro IPMI virtual media via `192.168.66.100`) is staged and tested.
- [ ] Operator SSH public key is generated and its private key is stored in `ahara-trust` (`nas-ssh-key`) and an offline break-glass backup.

---

## 2. Two-Way PostgreSQL 18 Strategy (Temporary Writable EC2 Host)

Because external/active writers (`sulion`, `harbor`, `ci-ingest`) should not lose
writes during the Supermicro rebuild, cutover uses a **temporary writable EC2
instance running stock PostgreSQL 18** (with `pg_trgm` and `pgvector` installed
at the exact same major version).

### Design Rules
- **Single-writer invariant**: Never allow both TrueNAS PG 18 and EC2 PG 18 to accept writes simultaneously.
- **Trust boundary**: Keep `sulion-enclave` (devbox) outside the production trust boundary; run production EC2 in the existing private VPC subnet reachable over the `ahara-vpn` WireGuard tunnel (`10.42.20.0/23`), with security group restricted to the Lambda SG and WireGuard peer (`192.168.66.0/24`).
- **Two-way verification**: Rehearse **both** directions (TrueNAS -> EC2, and EC2 -> disposable stock PG 18) before cutting over production writes.

### Stage A — Build & Rehearse Against Temp EC2 PG 18 + Sulion Control (Zero Production Impact)
1. Provision a temporary private EC2 instance (`>= 4 vCPUs / 16 GiB RAM`, **>= 250 GB encrypted gp3 EBS**, `en_US.UTF-8` locale) with:
   - Stock PostgreSQL 18 + `pg_trgm` + `pgvector` (`0.8.x`) + `postgis`, AND
   - Docker Compose runtime to host the **Sulion control plane** (`sulion-backend`, `sulion-broker`, `sulion-retrieval`, `sulion-frontend`) during the Supermicro rebuild so `sulion.services.ahara.io`, Plan MCP, Brain, and `sulion-enclave` stay live throughout the migration.
2. Run read-only [`pg-inspect.sh`](../scripts/pg-migration/pg-inspect.sh) against TrueNAS (`192.168.66.3:5432`) as `ahara`.
3. Run a non-disruptive rehearsal export with [`pg-export.sh`](../scripts/pg-migration/pg-export.sh) (`--databases sulion,sulion_broker,harbor,ahara_engineering_quality`; `agents_of_glass`, `sonarqube`, and dev `vellum_*` omitted) -> encrypt with `age` -> upload to S3 (`--s3-uri s3://<backup-bucket>/pg-rehearsal/<ts>/`).
4. From the EC2 host (with native PG 18 installed), fetch from S3, verify SHA-256 manifest, decrypt, and run [`pg-restore.sh`](../scripts/pg-migration/pg-restore.sh) (`--jobs 4`) into the empty EC2 PG 18 cluster. Note: TrueNAS's `ahara` superuser role is recreated automatically from `globals.sql` while target bootstrap `postgres` stays intact.
5. **Temporary Sulion control plane wiring on EC2** (during Stage B cutover):
   - Copy `/mnt/apps/apps/sulion-broker/master.key` encrypted to EC2 (`0400`, mounted `:ro` into `sulion-broker`).
   - Run `sulion-backend` with `SULION_NODE_LAN_CIDR=192.168.66.0/24` (real IP preserved across no-NAT WireGuard) and `SULION_NODE_TLS_SAN=<temp-ec2-private-ip>`.
   - Use EC2's IAM instance profile (or SSM env) for S3 archive/upload & SSM access instead of `ahara-trust` enrollment from AWS.
   - Switch `ahara-reverse-proxy` upstream for `sulion.services.ahara.io` to `<temp-ec2-private-ip>:30080` (intra-VPC).
   - Allow `192.168.66.4 -> <temp-ec2-ip>:{30081,5432}` in `ahara-vpn`, repoint `sulion-enclave` to `wss://<temp-ec2-ip>:30081/ws/nodes` (clearing `control-key.pub` / `control-tls.pem`), and approve the node in the Sulion UI.
   - Run `nas-text-embeddings-inference` (`ghcr.io/huggingface/text-embeddings-inference:cpu-1.9`, `nomic-embed-text-v1.5`) alongside Sulion on the temp EC2 (`t3.xlarge`, 4 vCPU / 16 GiB RAM, 250 GB gp3 @ 500 MB/s) so semantic Brain/retrieval search and indexing stay 100% live during the rebuild.
5. Run [`pg-verify.sh`](../scripts/pg-migration/pg-verify.sh) against EC2 PG 18 with real application roles (with scheduled jobs and outbound integrations disabled). Record elapsed restore time and any warnings.
6. Wipe and re-init the EC2 PG 18 data directory so it is guaranteed empty for Stage B.

### Stage B — Cutover Production Writes from TrueNAS to Temp EC2 PG 18
- [ ] Announce downtime window.
- [ ] Stop all PostgreSQL writers:
  - Stop `sulion`, `harbor`, and `ahara-observability` stacks on TrueNAS (and pause `sulion-node`/`ingester`/`code-intel` on `192.168.66.4`).
  - Disable/throttle `ci-ingest` and `ahara-db-migrate-truenas` Lambda triggers (or set reserved concurrency to 0 temporarily).
  - Verify `pg_stat_activity` on `192.168.66.3:5432` shows zero active non-admin sessions (`pg-inspect.sh`).
- [ ] Take **final** TrueNAS PG 18 export (`pg-export.sh`) -> `age`-encrypted -> S3 (`s3://<backup-bucket>/pg-final-truenas/<ts>/`) + local verified copy.
- [ ] Restore final archives onto the empty EC2 PG 18 instance (`pg-restore.sh`) and pass full verification (`pg-verify.sh`).
- [ ] Stop TrueNAS PostgreSQL 18 permanently (prevent accidental split-brain writes).
- [ ] Update connection endpoints (SSM `/ahara/truenas-db/*` or DNS/routing as planned) to point at EC2 PG 18, re-enable writers, and confirm production reads/writes land on EC2 PG 18.
- [ ] Take final backups of all remaining non-PG stateful data on TrueNAS:
  - Stop SQLite-backed containers (`airwave`, `legato`, `grafana`, `house-sensors`, `vellum-and-vector` PostGIS 18 + `atlas-data`, `antropy`, `nas-falkordb`, InfluxDB, NPM, any Navidrome).
  - Export `vellum-and-vector` PostGIS 18 (`127.0.0.1:54328`) with `pg-export.sh`.
  - Copy `/mnt/apps/apps/sulion-broker/master.key`, all `/mnt/apps/apps/*` state, Docker named volumes, and `/mnt/apps/shares/*` off-host and verify file manifest checksums.

### Stage C — Explicit Approval Gate Before Disk Erasure
Present to the operator for explicit sign-off before touching Supermicro disks:
- [ ] Verified S3 URIs and checksums for final PG 18 archives (and PostGIS 18 archive).
- [ ] Verified off-host file backup manifest comparison and `master.key` checksum.
- [ ] Proof that EC2 PG 18 is healthy and serving (or verified off-host restore passed).
- [ ] Exact physical `/dev/disk/by-id/*` identifiers to erase vs. preserve.
- [ ] List of any unresolved gaps.

> **Rollback point**: Before disk erasure, if any critical restore fails and EC2 has not accepted new writes, TrueNAS can resume immediately. Once EC2 accepts writes, EC2 is authoritative. Once disks are erased, recovery depends entirely on the verified off-host copies.

### Stage D — Install NixOS on Supermicro & Return-Migrate PG 18
- [ ] Install NixOS on Supermicro via `bootstrap-nas` (UEFI, ZFS pools/datasets, mount-dependency guards, native PG 18 with `pg_trgm` + `pgvector`, SMB3 Samba, Nginx with `ahara-trust` wildcard TLS, single-node K3s with read-only agent RBAC and non-overlapping CIDRs `10.244.0.0/16` / `10.245.0.0/16`).
- [ ] Test missing-dataset boot failure behavior (no DB init on boot disk, no empty share served, K3s does not start, SSH from `192.168.67.2` stays up).
- [ ] Restore shared files (`/mnt/apps/shares/*`) and app state (`/mnt/apps/apps/*`, Docker volumes, `sulion-broker/master.key`), and test Windows SMB client access (authorized + restricted accounts).
- [ ] **Return cutover from EC2 PG 18 to NixOS PG 18**:
  - Stop all writers targeting EC2 PG 18; confirm zero active sessions.
  - Run `pg-export.sh` against EC2 PG 18 -> `age`-encrypted -> S3 (`s3://<backup-bucket>/pg-final-ec2/<ts>/`).
  - Run `pg-restore.sh` into the empty NixOS PG 18 cluster and pass `pg-verify.sh` (real app roles + row counts + sequences + grants).
  - Stop EC2 PG 18 (keep EBS snapshot retained until NixOS passes cold reboot + new-host backup restore).
  - Point endpoints back to `192.168.66.3:5432` and bring up workloads one dependency chain at a time.
- [ ] **Post-cutover verification**:
  - Cold reboot the Supermicro; verify ZFS mount order, PG 18, Samba, Nginx, and all workloads recover cleanly.
  - Run a fresh backup FROM the new NixOS PG 18 host and verify an independent off-host restore from that backup.
  - Verify ZFS scrub/SMART/snapshot alerts (trigger one test alert) and restore one deleted file from a ZFS snapshot.
  - Only after all checks pass, terminate the temporary EC2 instance and retire temporary resources.
