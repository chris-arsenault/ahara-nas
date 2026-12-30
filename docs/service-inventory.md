# TrueNAS (`192.168.66.3`) Service & State Inventory

This document traces every service targeting the Supermicro TrueNAS host
(`192.168.66.3`, IPMI `192.168.66.100`) from DNS through proxies and containers
to storage, databases, jobs, and secrets.

Items marked **[VERIFIED: Git]** come from checked-in repositories under
`/home/sulion/repos`. Items marked **[UNVERIFIED: Host]** exist only on the live
TrueNAS machine and must be captured via
[`scripts/discovery/discover-truenas.sh`](../scripts/discovery/discover-truenas.sh)
before any cutover or disk erasure.

---

## 1. Platform Core Services on `192.168.66.3`

### 1.1 Shared PostgreSQL 18 (`192.168.66.3:5432`)
- **Status**: **[VERIFIED: Host 2026-12-30]** Running as TrueNAS App `ix-postgres-postgres-1` (`PostgreSQL 18.6`, `pgvector/pgvector:0.8.6-pg18-trixie`).
  - **Bootstrap superuser**: `ahara` (NOT `postgres` — matches SSM `/ahara/truenas/pg-admin-user`).
  - **Encoding / Locale / Tablespaces**: `UTF8`, `libc`, `en_US.utf8` / `en_US.utf8`, all `pg_default` (zero custom tablespaces).
  - **Default `postgres` DB**: `7686 kB`, **0 stray user tables**.
  - **Total active database size**: **~64 GiB** (`sulion` 49 GB + `harbor` 9.96 GB + `ahara_engineering_quality` 4.76 GB + `sulion_broker` 17 MB).
- **Network**: Reached on LAN (`192.168.66.3:5432`) and from AWS VPC (`10.42.20.0/23` via WireGuard, allowed in `ahara-vpn` `aws-lambda-to-truenas-postgres`).
- **Provisioner**: `ahara-db-migrate-truenas` Lambda (`ahara-infra/infrastructure/terraform/services/db-migrate-truenas.tf`), using SSM `/ahara/truenas/pg-admin-user` and `/ahara/truenas/pg-admin-password`.
- **Live Databases (verified 2026-12-30)**:
  | Database | Size | Owner / Roles | Extensions | Status / Writers |
  |---|---|---|---|---|
  | `sulion` | **49 GB** | Owner `ahara`; `sulion_app`, `sulion_app_app`, `sulion_app_reader` | `vector@0.8.2`, `pg_trgm@1.6` | **ACTIVE** — `sulion-backend`, `sulion-retrieval`, `sulion-enclave` |
  | `harbor` | **9.96 GB** | Owner `ahara`; `harbor_app_app`, `harbor_app_reader` | none | **ACTIVE** — `harbor` backend (Alembic + OANDA 300s ingest) |
  | `ahara_engineering_quality` | **4.76 GB** | Owner `ahara`; `ahara-observability_engineering_app`, `..._reader` | none | **ACTIVE** — AWS `ci-ingest` Lambda; read by Grafana |
  | `sulion_broker` | **17 MB** | Owner `ahara`; `sulion_broker_app`, `sulion_broker_reader` | none | **ACTIVE** — `sulion-broker` |
  | `agents_of_glass` | 13 MB | Owner `ahara`; `agents_of_glass_app` | `vector@0.8.2` | **DROPPED** (owner decision 2026-12-30) — omit from export |
  | `sonarqube` | 68 MB | Owner `ahara`; `sonarqube_app` | none | Retired (`truenas: false`) — safe to omit |
  | `vellum_generation` | 7.6 MB | Owner `ahara`; `vellum-and-vector_generation_{app,reader}` | none | Empty legacy DB (moved to AWS/standalone) — safe to omit |
  | `vellum_maps` | 7.6 MB | Owner `ahara`; `vellum-and-vector_maps_{app,reader}` | none | Empty legacy DB (live PostGIS 18 runs in `vellum-and-vector` stack) — safe to omit |
- **Export / Restore**: `scripts/pg-migration/pg-export.sh` (`pg_dumpall --globals-only` + per-DB `pg_dump -Fc --create`, `age`-encrypted + SHA-256 manifest + S3 copy) and `pg-restore.sh` + `pg-verify.sh`.
- **User-visible proof**: Real app roles (`sulion_app_app`, `sulion_broker_app`, `harbor_app_app`, `ahara-observability_engineering_reader`) connect, pass row-count/sequence/grant checks, perform a verified read+write (and read-only denial for readers), and Sulion/Harbor/Grafana queries succeed.

### 1.2 Hardware, ZFS Storage Pools & Windows SMB Shares
- **Status**: **[VERIFIED: Host 2026-12-30]**
  - **Host**: Supermicro, 72 vCPUs, 125 GiB RAM; active NIC `ens1f0` (`e8:4d:d0:c1:5c:9f`, `192.168.66.3/24`).
  - **Boot disk (`boot-pool`, 464G, SMART PASSED)**: `/dev/disk/by-id/ata-Samsung_SSD_870_EVO_500GB_S6PXNL0Y709418P` (`/dev/sde`).
  - **Data pool (`apps`, 1.73T RAID10 — 2x 2-way mirrors, 263G alloc / 1.48T free, 0 errors, all 4 SMART PASSED)**:
    - `/dev/disk/by-id/ata-SAMSUNG_MZ7WD960HAGP-00003_S186NYADC03134` (`/dev/sda`)
    - `/dev/disk/by-id/ata-SAMSUNG_MZ7WD960HAGP-00003_S186NYADC00038` (`/dev/sdb`)
    - `/dev/disk/by-id/ata-SAMSUNG_MZ7WD960HAGP-00003_S186NYADC00086` (`/dev/sdc`)
    - `/dev/disk/by-id/ata-SAMSUNG_MZ7WD960HAGP-00003_S186NYADC00076` (`/dev/sdd`)
  - **Live SMB shares & ACLs** (34.0 GiB total):
    - `public` -> `/mnt/apps/shares/public` (33.9G, `acl=posix`, `mode=777`, `share(3001):share(3000)`).
    - `legato` -> `/mnt/apps/shares/legato` (116M, `acl=nfsv4`, `mode=2771`, `legato(42173):legato(42173)`, single allow ACE `group:legato:rwxp...:fd-----:allow`, zero DENY rules — translates cleanly to POSIX ACLs).
  - **Live SMB users**: `share` (`3001:3000`), `tsonu` (`3003:3001`), `sulion` (`7321:7321`), `legato` (`42173:42173`).
  - **Legacy `/mnt/apps/apps/sulion` (59.6G)**: Confirmed old pre-enclave standalone state (`39G repos`, `4.7G containers`, `933M workspaces`, `559M android-sdk`) — NOT mounted by the active split control plane (`sulion/compose.yaml` mounts only `/mnt/apps/apps/sulion-broker`, 96K).
- **NixOS Precedent**: Working Windows SMB3 configuration exists in `sulion/nix/modules/sulion-samba.nix` (`pkgs.samba4Full`, SMB3-only, `acl_xattr fruit streams_xattr`, `acl_xattr:ignore system acls = no`, `store dos attributes = yes`, POSIX default ACLs via `tmpfiles`, interactive `smbpasswd -a`, nftables `tcp/445` scoped to LAN CIDRs).
- **Legato SMB details** (`legato/deploy/truenas/`): Share `\\192.168.66.3\legato` -> `/mnt/apps/shares/legato` (`VST`, `samples`, `kontakt`), UID/GID `42173:42173`, currently `acltype=nfsv4` on TrueNAS.
- **Export / Restore**: Off-host file copy with manifest checksum comparison (`rsync`/`rclone` or ZFS send/recv to off-host target) -> restore file contents into fresh NixOS ZFS datasets with POSIX permissions (inspect NFSv4 deny/inheritance rules during host discovery before dropping NFSv4 ACLs).
- **User-visible proof**: From a Windows client with both an authorized account and a restricted account: create, rename, delete, verify denied access, verify inherited permissions, and verify media server read-only access to `/mnt/apps/shares/public/Music`.

### 1.3 Komodo Core (`192.168.66.3:30160`)
- **Status**: **[VERIFIED: Git]** Reached from AWS `ahara-komodo-proxy` Lambda (`10.42.20.0/23 -> 192.168.66.3:30160`, `aws-komodo-deploy`). Secrets: `/ahara/komodo/api-key`, `/ahara/komodo/api-secret`. Komodo's own internal database and host-only stack definitions/env overrides are **[UNVERIFIED: Host]**.
- **Replacement Decision**: Open — see [`docs/runtime-evaluation.md`](runtime-evaluation.md). Preserve Komodo definitions and SSM secret references until every migrated workload passes verification.

### 1.4 Nginx Proxy Manager (NPM) & `*.local.ahara.io`
- **Status**: **[VERIFIED: Host 2026-12-30]** Running as TrueNAS App `ix-nginx-proxy-manager-npm-1` (`2.15.1`). Live active routes reconciled into `hosts/nas/topology.json` (`hosts/nas/tls.nix`):
  - Keep: `dashboard.local.ahara.io` (`:30038`, ws + custom `User-Agent` header), `sulion.local.ahara.io` (`:30080`, ws + `3600s` timeouts + `proxy_buffering off`), `wiim.local.ahara.io` (`:7880`, Airwave), `events.local.ahara.io` (`:8085`, house-sensors), `influx.local.ahara.io` (updated from old `:30115` to live `:18086`).
  - Direct DNS only: `legato.local.ahara.io` (mTLS gRPC `:7823`, served directly).
  - Retire: `music` (`:30279`, Navidrome intentionally dropped), `dns` (`:30043` dead AdGuard), `proxy` (`:30017` NPM UI), `nas` (`:8443` TrueNAS UI), `jobs` (`:30155`).

### 1.5 Navidrome, AdGuard Home, and Legacy TrueNAS Apps
- **Navidrome**: **[DROPPED — Owner Decision 2026-12-30]** Currently running as `ix-navidrome-navidrome-1` (`0.63.2`, `:30279`, `music.local.ahara.io`), intentionally omitted from `ahara-nas` (will be rebuilt fresh if ever needed; music files survive in `/mnt/apps/shares/public/Music` for `airwave`).
- **AdGuard Home**: **[VERIFIED: Host 2026-12-30]** Confirmed absent on TrueNAS (already replaced by `ahara-vpn` `dnsmasq`).
- **SonarQube (`nas-sonarqube`)**: **[VERIFIED: Host 2026-12-30]** Confirmed absent (only unused legacy volumes `sonarqube_sonarqube_{data,logs}` remain).

---

## 2. Active TrueNAS Workloads (All 10 `truenas: true` Repos)

| Workload | Public / LAN Endpoints & Ports | Storage & Stateful Data | PostgreSQL / SQLite | Scheduled Jobs & External Clients | Secret References (Paths / SPIFFE IDs Only) | Export / Restore & Proof Check |
|---|---|---|---|---|---|---|
| **`sulion`** | Public `sulion.services.ahara.io` -> ALB (Cognito JWT + WS + `buffering=off`) -> `:30080`. LAN `:30081` TLS/WS (`192.168.66.0/24` only: `/ws/nodes`, `/broker`, `/retrieval`). | `/mnt/apps/apps/sulion-broker/master.key` (**CRITICAL — irreplaceable broker encryption key!**). S3 buckets `sulion-archive-*`, `sulion-uploads-*`. | Shared PG 18: `sulion` (`pg_trgm`, `vector`), `sulion_broker`. | `sulion-enclave` (`192.168.66.4`) node/broker/retrieval client; 30-day archive/purge loop; TEI calls (`:5361`); Plan MCP. | SPIFFE `sulion/{backend,broker,retrieval,code-intel}`; `/ahara/truenas-db/sulion/{app,broker}/url`; `/ahara/sulion/{secret-broker-registration-token,retrieval-token,code-intel-token,archive-bucket,upload-bucket}`; `/ahara/cognito/*`. | Back up `master.key` encrypted off-host + PG 18 `sulion` & `sulion_broker`. **Proof**: `sulion-enclave` pairs/connects, web UI loads history, `with-cred` issues a brokered credential, Brain/retrieval search returns results. |
| **`ahara-observability`** | Public `dashboards.services.ahara.io` -> ALB (passthrough) -> `:30038` (Grafana). VPN/LAN Envoy JWT `:8428` (VM), `:3100` (Loki), `:4317/:4318` (OTLP). LAN `:18086` (InfluxDB 2.9). `node-exporter` uses `pid: host`. | `/mnt/apps/apps/ahara-observability/{grafana,victoriametrics,vmagent,alloy,loki,tempo,influxdb,influxdb-config}` (UID/GID `2401:2401`). | Shared PG 18 reader on `ahara_engineering_quality`; Grafana SQLite DB in `/var/lib/grafana`; InfluxDB BoltDB+TSM; VM/Loki/Tempo blocks. | `vmagent` scrapes `192.168.66.1:9100` (30s); AWS reverse-proxy Alloy pushes metrics/logs/OTLP; `ci-ingest` writes PG; `grafana-dashboard-{bootstrap,deploy}` Lambdas hit `:30038`; `house-sensors` writes InfluxDB `:18086`. | SPIFFE `ahara-observability/secret-fetch`; `/ahara/observability/{grafana-admin-password,grafana-secret-key,grafana-cognito-client-secret,influxdb-admin-token,ingest-*}`; `/ahara/truenas-db/ahara-observability/engineering/reader/*`. | Stop Grafana/InfluxDB/VM/Loki/Tempo before archival (or use `influx backup` + SQLite `.backup`); keep `grafana-secret-key` in SSM intact. **Proof**: Open existing Grafana dashboard, query credentialed PG + InfluxDB + VictoriaMetrics data sources. |
| **`airwave`** | Public `api.airwave.ahara.io` -> ALB (Cognito JWT, `buffering=off`) -> `:7882`. LAN (`network_mode: host`): `:7882` (API/DLNA/UPnP, also reachable from IoT `192.168.30.0/24`), `:7880` (LAN UI). SSDP multicast is offloaded to `ahara-collector` (`192.168.30.2`). | `/mnt/apps/shares/public/Music` (media library); Docker named volume `airwave-data:/data` (`art_cache.db`, `device_config.db`, `playlists.db`). | Local SQLite DBs in `airwave-data`. | Polls `https://collector.local.ahara.io:8443` for WiiM inventory & SSDP lease; 300s music scan. | SPIFFE `airwave/backend`; `/ahara/airwave/collector/api-token`. | Stop container, copy `airwave-data` SQLite DBs (with `-wal`/`-shm` checkpointed) + preserve `/mnt/apps/shares/public/Music` path. **Proof**: Load playlists & device config, browse music library, stream track to a WiiM device or HTTP client. |
| **`legato`** | LAN-only (`legato.local.ahara.io`): `:7823/tcp` (mTLS gRPC), `:7824/tcp` (HTTP bootstrap), `:7825/udp` (LAN discovery), `:9464/tcp` (Prometheus). | `/mnt/apps/shares/legato/{VST,samples,kontakt}` (ro in container, rw over SMB), `/mnt/apps/apps/legato` (SQLite + logs), `/mnt/apps/apps/legato/config` (mTLS certs/CA). UID/GID `42173:42173`. | Local SQLite DB in `/var/lib/legato`. | macOS/Windows `legatofs` clients via gRPC + UDP discovery; SMB writes from workstations. | None in SSM; local mTLS certs under `/mnt/apps/apps/legato/config/certs/`. | Stop container, back up `/mnt/apps/apps/legato` (DB + certs) and `/mnt/apps/shares/legato`. **Proof**: `legatofs` client discovers/connects over mTLS `:7823` without re-enrolling and reads sample files; SMB write works as `legato`. |
| **`house-sensors`** | LAN-only `:8085/tcp` (`volt-event` UI). 6 containers. | Docker named volumes: `downsampling-medium-state`, `downsampling-long-state`, `raw-archive-state`, `raw-archive-aws-identity`. Time-series lives in InfluxDB `:18086` + S3 `house-sensors-raw-archive-*`. | None (InfluxDB `:18086`). | Pulls `http://192.168.30.2:8850` (`ahara-collector`); loops every 60s/3600s; pushes OTLP to `:4318`. | SPIFFE `house-sensors/{raw-archive,environment-sensors,volt,volt-event,downsampling}`; `/ahara/observability/{influxdb-admin-token,ingest-client-*}`; `/ahara/house-sensors/{collector/api-token,raw-archive/s3-bucket}`. | Stop containers, archive the 3 JSON state volumes (`*_state.json`); AWS identity volume re-enrolls automatically via `ahara-trust`. **Proof**: New sensor points appear in InfluxDB and `volt-event` `:8085` renders historical voltage data. |
| **`harbor`** | LAN-only `:30091/tcp` (React SPA + `/api` + `/ws` proxy). | None on host disk (stateless containers). | Shared PG 18: `harbor` (`harbor_app_app`). | OANDA Practice REST/stream + 300s book recorder; Alembic runs automatically at container startup; Cognito JWT auth. | SPIFFE `harbor/backend`; `/ahara/truenas-db/harbor/app/*`; `/ahara/harbor/{oanda-account-id,oanda-api-token}`; `/ahara/cognito/*`. | Restored via PG 18 `harbor` archive. **Proof**: Login to `:30091`, verify historical candles/books query cleanly, and verify Alembic sees current head without error. |
| **`vellum-and-vector`** | LAN-only: `atlas` (`network_mode: host`, binds `192.168.66.3:4123`), `database` (`127.0.0.1:54328`). | Docker named volumes: `atlas-postgres` (dev data — not migrated), `atlas-data` (`/data/maps`, `/data/generation`). | **Unifying onto shared NixOS PG 18 + PostGIS** (`hosts/nas/postgres.nix` ships `postgis` alongside `pgvector` + `pg_trgm`). Current `atlas-postgres` container holds dev data only and does **not** need migration (owner decision 2026-12-30). | Interactive LAN map editor (`192.168.66.3:4123`). (Cloud Lambdas use AWS RDS separately.) | Komodo `secret-paths.yml`: `/ahara/vellum-and-vector/database/*`. | No DB migration required; re-initialize schema on unified NixOS PG 18 + PostGIS. **Proof**: Open `http://192.168.66.3:4123`, verify PostGIS queries succeed against shared PG 18. |
| **`antropy`** | Public `server.biotropy.ahara.io` -> ALB (unauth `/stream`, `/health`) -> reverse-proxy (WS, `buffering=off`) -> `:8095`. Currently `BIOTROPY_DISABLED=true` (idle `/health` only). `cpuset: "0-17"`, `mem_limit: 16g`. | Docker named volume `biotropy-state:/data` (simulation checkpoints). | None. | Idle while disabled; autosaves every 1800s when enabled. | Komodo `secret-paths.yml`: `/ahara/antropy/operator-token`. | Archive `biotropy-state` volume. **Proof**: `GET /health` returns 200 locally and via `https://server.biotropy.ahara.io/health`; checkpoint files intact in `/data`. |
| **`nas-falkordb`** | LAN-only `:23000/tcp` (Redis/FalkorDB), `:23001/tcp` (Browser UI). | `/mnt/apps/apps/nas-falkordb/data` (`--appendonly yes`). | FalkorDB AOF/RDB files. | LAN graph queries. | None. | Stop container (or `BGSAVE` + stop) and archive `/mnt/apps/apps/nas-falkordb/data`. **Proof**: `GRAPH.LIST` on `:23000` returns existing graphs and node counts match; Browser UI loads on `:23001`. |
| **`nas-text-embeddings-inference`** | LAN-only `:5361/tcp` (HTTP embeddings API, `cpus: "8"`). | `/mnt/apps/apps/nas-text-embeddings-inference/model-cache` (Hugging Face `nomic-ai/nomic-embed-text-v1.5`, rebuildable cache). | None. | Called by `sulion-retrieval` every 300s. | None. | Cache can be copied or re-downloaded from HF at pinned rev `e5cf08aadaa33385f5990def41f7a23405aec398`. **Proof**: `POST http://192.168.66.3:5361/embed` returns 768-dim vector; `sulion-retrieval` health check passes. |

---

## 3. Host Discovery Status

**All live host discovery items were closed on `2026-12-30`** (hardware, all 5 disk `/dev/disk/by-id/*` + SMART, `apps` RAID10 + `boot-pool`, SMB shares/users/ACLs, all 10 Git stacks, Navidrome & `agents_of_glass` dropped, `vellum-and-vector` unifying onto native NixOS PostGIS 18 without migrating dev DB, NPM routes & `advanced_config`, and live PostgreSQL 18.6 sizes/roles/locales/extensions/stray-table check). Final active PG 18 migration set: `sulion`, `sulion_broker`, `harbor`, `ahara_engineering_quality`.
