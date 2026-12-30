# ahara-nas

Declarative NixOS replacement for the Supermicro TrueNAS host (`192.168.66.3`),
structured as a dual-responsibility **NAS + Sulion Control Plane** appliance
following the established conventions in `ahara-vpn`, `ahara-trust`,
`ahara-collector`, and `sulion` (`sulion-enclave`).

## Current Status

- **Phase 1 (Complete — disposable fixture verified)**: Service inventory,
  two-way temporary EC2 PostgreSQL 18 cutover runbook, read-only TrueNAS
  discovery script, and Docker-tested PG 18 export/encrypt/restore/verify
  tooling.
- **Phase 2 (Complete — TCG VM verified)**: NixOS 26.05 flake, ZFS/mount-guard
  storage, SMB3 Samba, native PostgreSQL 18 (`pg_trgm` + `pgvector`), native
  Nginx (`*.local.ahara.io` via mirrored `modules/enroll.nix`), single-node K3s
  (`10.244.0.0/16` / `10.245.0.0/16`, `sulion` namespace + `PriorityClass`es +
  read-only agent RBAC), Alloy `journald` shipper, pull-based updater,
  `bootstrap-nas`, CI workflow, and passing 8-subtest TCG VM suite (`nas-vm`).

No live host changes, migrations, or disk erasures are performed from this
repository without separate explicit authorization.

## Repository Layout

- [`docs/architecture.md`](docs/architecture.md) — Locked-in dual-responsibility
  architecture (Lane 1 NixOS host, Lane 2 `sulion` K3s namespace, Lane 3 9 app
  namespaces, AWS SSM port-forwarding CI, read-only `kubectl` + Loki `logcli`).
- [`docs/service-inventory.md`](docs/service-inventory.md) — Full trace of all
  10 `truenas: true` workloads, shared PG 18, PostGIS 18, ZFS/SMB, NPM, and
  unverified host-only items.
- [`docs/cutover-runbook.md`](docs/cutover-runbook.md) — Blast-radius analysis
  and two-way cutover runbook using a temporary writable EC2 PostgreSQL 18 host.
- [`docs/runtime-evaluation.md`](docs/runtime-evaluation.md) — Recorded runtime
  decision (Single-Node K3s + Terraform over AWS SSM port forwarding).
- [`flake.nix`](flake.nix) & [`hosts/nas/`](hosts/nas/) — Declarative NixOS
  host (`nixos-26.05`, pinned `disko`, `topology.json` + host-local
  `machine-values.json`, byte-identical [`modules/enroll.nix`](modules/enroll.nix)).
- [`scripts/bootstrap-nas.sh`](scripts/bootstrap-nas.sh) — Boot-disk-only UEFI
  installer (never formats ZFS data disks; interactive `smbpasswd -a`).
- [`scripts/discovery/discover-truenas.sh`](scripts/discovery/discover-truenas.sh)
  — Read-only, secret-redacting audit script for live `192.168.66.3`.
- [`scripts/pg-migration/`](scripts/pg-migration/) — Repeatable PostgreSQL 18
  inspect, `age`-encrypted export, occupied-cluster-refusing restore, and
  real-role verify tooling.
- [`tests/`](tests/) — `site-validation.nix`, `nas-vm.nix` (TCG two-VM suite),
  and `test-pg-migration.sh` (disposable `pgvector:pg18` Docker rehearsal).

## Verification Commands

```bash
# Shell lint (bash -n + shellcheck)
make lint

# Pure Nix flake evaluation + site assertion checks
make validate-nix

# Full two-VM TCG NixOS integration suite (nas-vm)
make test-nix

# End-to-end PostgreSQL 18 Docker rehearsal
make test-pg-migration
```
