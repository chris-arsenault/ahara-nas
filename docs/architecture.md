# `ahara-nas` Target Architecture

This document records the locked-in architecture for replacing the Supermicro
TrueNAS host (`192.168.66.3`, IPMI `192.168.66.100`) with a reproducible NixOS
appliance.

---

## 1. Dual Primary Responsibility (Three Separable Lanes)

`ahara-nas` separates host storage/database infrastructure from the Sulion
control plane and from hosted personal applications so each evolves and deploys
independently:

| Lane | Owner / Deploy Path | Responsibilities |
|---|---|---|
| **Lane 1: Host Appliance** | `ahara-nas` (`release` branch pull + `nas-health-check` rollback) | OpenZFS pools/datasets + hard mount guards; native SMB3 Samba; native PostgreSQL 18 (`pg_trgm` + `pgvector`) + scheduled `age`->S3 backups; native Nginx (`*.local.ahara.io` via `ahara-trust` `enroll.nix`); native `node-exporter` + `alloy` (`journald` -> Loki); single-node `services.k3s` (Traefik disabled, `PriorityClass`es, read-only agent RBAC); host `nftables`; trust-only SSH. |
| **Lane 2: Sulion Control Plane** | `sulion` repo -> Terraform (`kubernetes` provider) over SSM -> VPN -> `:6443` | Dedicated `sulion` namespace, `PriorityClass: sulion-critical`, `maxUnavailable: 0` readiness-gated rollouts, `:30080` (ALB) + `:30081` (`externalTrafficPolicy: Local` preserving `192.168.66.4` peer IP), `/mnt/apps/apps/sulion-broker/master.key` mounted `:ro`. `sulion` CI advances `node-release` for `sulion-enclave` only after K3s rollout succeeds. |
| **Lane 3: Hosted Personal Apps** | Each of the 9 app repos -> Terraform over SSM -> VPN -> `:6443` | Dedicated per-app namespaces (`ahara-observability`, `airwave`, `legato`, `house-sensors`, `harbor`, `vellum-and-vector`, `antropy`, `nas-falkordb`, `nas-tei`), ZFS-backed `hostPath` volumes (no custom CSI), readiness-gated rollouts + automatic old-pod retention on failure. |

---

## 2. CI Deployment Path (Standard Tooling Over Existing VPN)

GitHub Actions (`ubuntu-latest`, `main`-only OIDC) reaches K3s (`192.168.66.3:6443`)
without static VPN keys, without public ports, and without custom proxy daemons:

```text
GitHub Actions (ubuntu-latest, OIDC main-only)
  --> aws ssm start-session (AWS-StartPortForwardingSessionToRemoteHost, $0/mo)
  --> existing VPC EC2 instance (no shell access, port-forward only)
  --> WireGuard tunnel (10.42.20.0/23 -> 192.168.66.3:6443, ahara-vpn allowlist)
  --> K3s API (namespace-scoped ServiceAccount RBAC, --tls-san includes 127.0.0.1)
  --> standard `terraform apply` (wait_for_rollout = true) / `kubectl rollout status`
```

- **Synchronous CI feedback**: `terraform apply` / `kubectl rollout status` waits
  for pod readiness probes. If a new image crashes, K3s keeps the previous
  healthy pod serving and CI immediately fails RED with rollout diagnostics.
- **Zero K3s state lock-in**: All authoritative data lives on NixOS ZFS datasets
  and native PostgreSQL 18. Every K8s resource lives in Terraform/Git. Normal
  K3s upgrades happen in place one minor version at a time; worst-case recovery
  is wiping K3s SQLite state in a maintenance window and re-applying Terraform.

---

## 3. Agent Observability (Read-Only Container & Host Logs)

Agents on `sulion-enclave` (`192.168.66.4`) get full diagnostic visibility into
both containers and NAS host logs without gaining write, exec, or SSH access:

1. **Container & deployment logs (independent of Loki)**: `ahara-nas` declares a
   read-only `ClusterRole` (`ahara-agent-readonly`: `get`/`list`/`watch` on
   `pods`, `pods/log`, `events`, `deployments`, `replicasets`, `statefulsets`,
   `daemonsets`, `services`, `nodes`, `namespaces` — strictly zero `secrets`,
   zero `pods/exec`, zero write verbs) bound to `sulion-agent-reader`. Agents use
   standard `kubectl -n <ns> logs ... --previous` and `kubectl get events -A`
   against `192.168.66.3:6443`.
2. **Host / NAS system logs (`journald`)**: Native NixOS `services.alloy` ships
   `systemd-journald` (ZFS, PostgreSQL 18, Samba, Nginx, K3s, `nas-update`) to
   Loki (`ahara-observability`), queried by agents using standard `logcli`.

---

## 4. Networking & Non-Overlapping Address Space

| Range / Address | Purpose |
|---|---|
| `192.168.66.3/24` | `ahara-nas` (`lan0`, gw/DNS `192.168.66.1` on `ahara-vpn`) |
| `192.168.66.100` | Supermicro IPMI out-of-band management |
| `192.168.66.4/32` | `sulion-enclave` (devbox: `:30081`, `:5432`, `:6443` read-only RBAC, Loki) |
| `192.168.67.2/32` | `ahara-trust` (ONLY allowed SSH `:22` source; CA/cert issuer on `:8443`) |
| `192.168.65.0/24`, `192.168.50.0/24` | Home LAN / Secure WiFi (`:443` Nginx, `:445` SMB3, LAN app ports) |
| `192.168.30.0/24` | IoT VLAN (`:7882` Airwave media stream only; SSDP stays on `192.168.30.2`) |
| `10.42.20.0/23` | AWS VPC via WireGuard (`:6443` K3s CI, `:5432` PG Lambdas, ALB/obs ports) |
| `10.244.0.0/16` | K3s Pod CIDR (**explicitly non-overlapping** with AWS VPC `10.42.20.0/23`!) |
| `10.245.0.0/16` | K3s Service CIDR (`cluster-dns = 10.245.0.10`) |

> **Critical invariant** (enforced by `lib/site-assertions.nix`): K3s's upstream
> default `10.42.0.0/16` overlaps the AWS VPC `10.42.20.0/23` and must never be
> used. `10.244.0.0/16` + `10.245.0.0/16` keeps WireGuard routing completely clean.

---

## 5. Resilience & Security Boundaries

- **Mount-dependency guards**: `postgresql.service`, `samba-smbd.service`, and
  `k3s.service` enforce `ConditionPathIsMountPoint` on `/mnt/apps/postgres`,
  `/mnt/apps/shares`, and `/mnt/apps/apps` respectively. If ZFS fails to import
  at boot, no blank DB initializes on the boot disk, no empty share is served,
  no pods start against stub directories, and SSH from `192.168.67.2` stays up.
- **Trust-mediated admin**: `users.mutableUsers = false`, `PermitRootLogin = no`,
  `PasswordAuthentication = no`, SSH pinned to `192.168.67.2/32`.
- **Wildcard TLS without ACME creds**: `modules/enroll.nix` (mirrored
  byte-for-byte from `ahara-trust`) enrolls `spiffe://ahara/appliance/nas` and
  fetches the household `*.local.ahara.io` cert for native Nginx.
- **Samba SMB3**: Reuses `sulion/nix/modules/sulion-samba.nix` (`samba4Full`,
  SMB3-only, `acl_xattr fruit streams_xattr`, POSIX default ACLs, interactive
  `smbpasswd -a`). Media/sample workloads mount shares `:ro`.

---

## 6. Required Sibling Repo Changes (Tracked Separately — Authorized per Repo)

- **`ahara-trust`**: Add `spiffe://ahara/appliance/nas` to `allowedWorkloads`
  and `certificateWorkloads`, and add `nas` (`192.168.66.3`, `nas-ssh-key`) to
  `management.terminal.hosts` in `hosts/trust/site.nix`.
- **`ahara-vpn`**: Add `trust-to-nas-ssh` (`192.168.67.2 -> 192.168.66.3:22`)
  and `aws-to-nas-k3s` (`10.42.20.0/23 -> 192.168.66.3:6443` in
  `tunnel_service_ports` and `hosts/gateway/site.nix`); retire `30090`, `53`,
  and (post-Komodo) `30160`.
- **`ahara-infra`**: Grant deploy OIDC roles narrow `ssm:StartSession` on
  `AWS-StartPortForwardingSessionToRemoteHost` for the VPC bridge instance;
  provision temporary EC2 PG 18 for cutover.
- **`ahara`**: Add SSM-tunneled Terraform/K3s deploy action alongside/replacing
  `deploy-truenas`.
- **`sulion`**: Provision read-only `kubectl` kubeconfig + `logcli` on
  `sulion-enclave` (`192.168.66.4`), and convert control-plane deployment to
  Terraform/K3s gating `node-release`.
