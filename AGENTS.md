# Agent Guidelines for `ahara-nas`

This repository replaces the Supermicro TrueNAS host (`192.168.66.3`) with a
reproducible NixOS appliance.

## Hard Safety Boundaries

1. **Separate authorization gates**: Code changes in Git, live host discovery,
   live database/service migration, and physical disk erasure each require
   separate explicit operator authorization. Never run destructive commands or
   erasure scripts against live hosts.
2. **Never commit secrets or database contents**: Only record SSM parameter
   paths, SPIFFE workload IDs, and secret names. Treat PostgreSQL global role
   dumps (`globals.sql`), `sulion-broker/master.key`, TLS private keys, and
   `age` secret identities as sensitive material that never enters Git or agent
   handoffs.
3. **Single authoritative writer**: During the temporary EC2 PostgreSQL 18
   cutover and return migration, only one PostgreSQL cluster may accept
   production writes at a time. Stop and verify all writers (including scheduled
   jobs and Lambdas) before taking final exports.
4. **Refuse occupied restore targets**: `scripts/pg-migration/pg-restore.sh`
   must always require an explicit target and refuse to restore into any cluster
   containing user databases, stray user objects in `postgres`, or non-bootstrap
   roles. Never pass `--no-owner` or `--no-privileges` to force a restore past
   errors.
5. **PostgreSQL version parity**: TrueNAS runs **PostgreSQL 18** with `pg_trgm`
   and `pgvector` (and `vellum-and-vector` runs a separate PostGIS 18 container).
   Always use PostgreSQL 18 client binaries (`pg_dump`, `pg_dumpall`,
   `pg_restore`, `psql`) matching the server major version.
6. **Clean up disposable containers**: Any Docker container, network, or volume
   started for testing or rehearsal must be cleaned up on exit. Leave no orphan
   containers behind.

## Established NixOS Conventions (for Phase 2+)

Follow the patterns established in `ahara-vpn`, `ahara-trust`,
`ahara-collector`, and `sulion`:

- `x86_64-linux`, `nixpkgs` on `nixos-26.05` (pinned rev
  `f7a2e428f5d71c47a5a938a3c5ad7138bb291093` as in `sulion/flake.lock`),
  `disko` pinned at `ff8702b4de27f72b4c78573dfb89ec74e36abdf1`.
- Mirror `ahara-trust/modules/enroll.nix` byte-for-byte into `modules/enroll.nix`.
- Separate Git-reviewed `topology.json` from machine-local `machine-values.json`.
- Reuse the working SMB3 + POSIX ACL Samba settings from
  `sulion/nix/modules/sulion-samba.nix`.
- Do not add feature flags or default-off knobs that silently disable features.
- Keep `requiredFeatures.kvm = false` in VM tests so CI runs under TCG.

## Handoff Standard

Every handoff must distinguish clearly between:
- a successful build / lint,
- a disposable fixture rehearsal, and
- a verified live migration.

Report changed files, checks actually executed, recovery evidence, current
authoritative data location, active writers, and the next safe action.
