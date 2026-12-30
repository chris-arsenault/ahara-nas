# Workload Runtime Evaluation (Replacing Komodo)

This memo captures the concrete workload requirements traced from all 10 active
`truenas: true` repositories so the Komodo replacement decision can be made on
evidence rather than assumptions.

**Status**: **DECIDED — Single-Node K3s (`services.k3s`) + Standard Terraform (`kubernetes` provider) over AWS SSM Port Forwarding**, with native NixOS services for all stateful infrastructure (ZFS, Samba, PostgreSQL 18, Nginx, Alloy, node-exporter). See [`docs/architecture.md`](architecture.md) for the full design.

### Decision Rationale
1. **Standard tooling, zero custom deploy plumbing**: Avoids inventing bespoke S3 polling daemons or custom diagnostics HTTP APIs; treats the existing multi-layer AWS <-> Home WireGuard tunnel as the secure VPN it already is.
2. **Synchronous CI feedback & safe rollouts for fast-moving `sulion`**: `terraform apply` (`wait_for_rollout = true`) / `kubectl rollout status` fails CI immediately on bad releases while K3s `maxUnavailable: 0` + readiness probes keep the previous healthy pod serving.
3. **Dual primary responsibility & isolation**: `sulion` runs in its own `sulion` namespace with `PriorityClass: sulion-critical` and separate Terraform state/RBAC, isolated from both NixOS OS upgrades and the 9 other app namespaces.
4. **Native read-only agent observability (MUST-HAVE)**: Standard read-only `kubeconfig` (`pods`, `pods/log`, `events`, `deployments` — zero `exec`, zero `secrets`, zero writes) gives agents on `sulion-enclave` direct `kubectl logs --previous` and `kubectl get events` even when Loki is down, paired with native NixOS `alloy` -> Loki (`logcli`) for host `journald` logs.
5. **Simple K3s upgrades & worst-case recovery**: Because all authoritative data lives on NixOS ZFS datasets and native PostgreSQL 18, K3s state is disposable; normal upgrades run in place one minor version at a time, and worst-case recovery is wiping K3s SQLite state and re-applying Terraform.
6. **Zero-cost CI connectivity**: GitHub Actions (`ubuntu-latest`, `main`-only OIDC) tunnels to `192.168.66.3:6443` via `aws ssm start-session` (`AWS-StartPortForwardingSessionToRemoteHost`) through an existing VPC EC2 instance ($0/mo extra, zero static VPN keys, CloudTrail-audited).
7. **Non-overlapping K3s CIDRs**: K3s uses `10.244.0.0/16` (pods) and `10.245.0.0/16` (services) so it never collides with AWS VPC `10.42.20.0/23`.

---

## 1. Real Workload Requirements (All 10 Active Stacks)

| Requirement | Affected Workloads | Implication |
|---|---|---|
| **Already structured as `docker compose` + `secret-paths.yml` + `truenas-roles-anywhere-bootstrap`** | All 10 stacks (`ahara/.github/workflows/ci.yml` validates `compose.yaml` and builds GHCR images tagged by 40-char git SHA) | Any non-Compose runtime requires rewriting manifests and CI deploy glue across 10 repos + `ahara` shared workflow. |
| **`network_mode: host` (explicit host IP/ports)** | `airwave` (`:7880`, `:7882` DLNA/UPnP reachable from IoT VLAN), `vellum-and-vector` (`192.168.66.3:4123` rejects wildcard bind) | Trivial in Docker/Compose (`network_mode: host`). In K3s, requires `hostNetwork: true` + `dnsPolicy: ClusterFirstWithHostNet`, losing pod-network isolation anyway. |
| **LAN UDP discovery port** | `legato` (`7825/udp` responder for `legatofs` clients, plus gRPC `7823/tcp`, HTTP `7824/tcp`, metrics `9464/tcp`) | Straightforward in Docker host/bridge port mapping. In K3s, requires NodePort/HostPort or ServiceLB for UDP. |
| **Host PID + rootfs read-only mount** | `ahara-observability` (`node-exporter`: `pid: host`, `/:/host:ro,rslave`) | Better replaced by NixOS native `services.prometheus.exporters.node`, removing this container requirement entirely. |
| **CPU pinning & memory cap** | `antropy` (`cpuset: "0-17"`, `cpus: 18`, `mem_limit: 16g`, `stop_grace_period: 120s`) | Native in Docker/Compose and systemd slices. In K3s, `cpuset` requires kubelet static CPU Manager policy + Guaranteed QoS. |
| **Multi-container stacks sharing an internal bridge** | `sulion` (4 containers), `ahara-observability` (8 containers), `house-sensors` (6 containers), `harbor` (2), `vellum-and-vector` (2) | Clean in Compose networks or K3s Pods/Services. |
| **Self-contained PostGIS 18** | `vellum-and-vector` (`postgis/postgis:18-3.7`, loopback `127.0.0.1:54328`) | Trivial in Docker/Compose. |
| **Secret injection** | 6 stacks already use `ahara-trust` + AWS IAM Roles Anywhere (`truenas-roles-anywhere-bootstrap`) so CI injects **zero secrets** — only public SSM paths & workload IDs. 2 stacks (`vellum-and-vector`, `antropy`) still rely on Komodo resolving SecureString SSM values via `secret-paths.yml`. | Migrating `vellum-and-vector` and `antropy` to Roles Anywhere (or reading SSM at container boot) removes the need for *any* remote secret-pushing deploy proxy! |
| **CI/CD coupling** | `ahara/.github/actions/deploy-truenas` invokes `ahara-komodo-proxy` Lambda (`192.168.66.3:30160`) to push `IMAGE_TAG` + resolved SSM env and redeploy on `main` push. | Replacing Komodo also means deciding how GitHub Actions triggers deploys on `192.168.66.3` (push via Terraform/API vs. pull-based release branches like `sulion-enclave`). |
| **Single-node bare metal, owner-only latency/uptime** | Stated rule in `ahara/TRUENAS-DEPLOY.md`: TrueNAS is single-host home hardware for owner-only workloads. | No multi-node failover or horizontal autoscaling is possible on one Supermicro box. |

---

## 2. Option Comparison

### Option A — Native Docker Engine + Terraform (`kreuzwerker/docker` or Compose-driven Terraform)
- **How it works**: NixOS manages `virtualisation.docker` and persistent ZFS mountpoints (`/mnt/apps/apps/<stack>`). Each app repo's Terraform (or a thin Terraform module over Docker) declares its containers/networks/restart policies and references immutable `ghcr.io/...:<sha>` images.
- **Pros**:
  - Low host overhead (~0 extra RAM/CPU control plane vs. K3s etcd/sqlite/apiserver/coredns/traefik).
  - Clean `terraform plan` / `apply`, empty follow-up plan, versioned deploy, rollback via image SHA, single deployment owner per resource, matches existing Terraform discipline in every Ahara repo.
  - Native support for `host` networking, UDP ports, `cpuset`, bind mounts, and restart policies.
  - Works smoothly with existing `truenas-roles-anywhere-bootstrap` containers (no secret injection in Terraform state once `vellum-and-vector` & `antropy` adopt Roles Anywhere).
- **Cons / Risks**:
  - Requires secure remote Docker daemon access from GitHub Actions / Terraform (over WireGuard + mTLS via `ahara-trust` CA, never unauthenticated TCP!) — OR running Terraform from the host/agent.
  - `kreuzwerker/docker` provider is container-centric (not native Compose), so multi-container stacks (`ahara-observability` with 8 containers, `house-sensors` with 6) are more verbose in HCL than `compose.yaml` unless encapsulated cleanly.
  - No built-in rolling zero-downtime replacement (container recreate causes brief seconds-long restart — acceptable per `TRUENAS-DEPLOY.md` owner-only rule).

### Option B — Pull-Based Docker Compose (Extending the `sulion-enclave` NixOS Pattern)
- **How it works**: Exactly how `sulion-enclave` (`sulion/nix/modules/sulion-deployer.nix`) and `ahara-{vpn,trust,collector}` already work: each workload repo's CI builds/pushes `ghcr.io/...:<sha>` and advances a release branch/pointer (or signed manifest). A root-owned systemd timer on `ahara-nas` polls the pinned SHA, runs `docker compose up -d` with `--env-file`, health-checks, and rolls back to the previous SHA on failure.
- **Pros**:
  - **Zero inbound deploy attack surface**: Closes port `30160` (`aws-komodo-deploy`), retires `ahara-komodo-proxy` Lambda, and needs no remote Docker/K8s API exposed over WireGuard!
  - Reuses all 10 existing `compose.yaml` files almost verbatim (only `vellum-and-vector` and `antropy` need SSM-at-boot or Roles Anywhere so no secrets travel through CI).
  - 100% consistent with all 4 existing NixOS hosts in this estate (`ahara-vpn`, `ahara-trust`, `ahara-collector`, `sulion-enclave`).
- **Cons / Risks**:
  - Not Terraform `plan/apply` for container resources (instead Git commit SHA + release branch + systemd health-checked rollback).
  - Requires adding a small, tested per-stack release poller (or a single generic NixOS module parameterized by stack list in `topology.json`).

### Option C — Single-Node K3s on NixOS + Terraform (`kubernetes` / `helm` provider)
- **How it works**: NixOS runs `services.k3s` (with Traefik disabled so NixOS Nginx owns `*.local.ahara.io`). App repos deploy Deployments/StatefulSets/Services via Terraform Kubernetes provider over WireGuard.
- **Pros**:
  - Continuous reconciliation, readiness/liveness-gated rolling updates, declarative `terraform plan/apply`, built-in ConfigMaps/Services/DNS.
  - Good fit if you plan to expand to multi-node scheduling or Kubernetes-native operators later.
- **Cons / Risks**:
  - Meaningful operational & networking overhead on a single host: CNI (`flannel`), CoreDNS, kube-proxy/iptables interacting with NixOS `nftables`, kube-apiserver TLS/cert rotation, storage PVs/PVCs on ZFS (avoiding a custom CSI controller per the migration brief).
  - Awkward fit for `airwave`/`vellum-and-vector` (`hostNetwork`), `legato` (UDP `7825`), and `antropy` (`cpuset: 0-17`).
  - Requires rewriting all 10 `compose.yaml` stacks into Kubernetes manifests/HCL and adapting `ahara/.github/workflows/ci.yml`.
  - Exposes kube-apiserver (`:6443`) to CI over WireGuard (requires mTLS/OIDC auth hardening).

### Option D — Keep Komodo Temporarily During OS Cutover, Replace Immediately After
- **How it works**: Run Komodo Core as a Docker stack on NixOS during the initial TrueNAS -> NixOS cutover so `ahara/.github/actions/deploy-truenas` and all 10 stacks work unchanged on day 1. Then migrate one representative workload (`airwave`) to the chosen replacement (Option A, B, or C) and retire Komodo once all 10 move.
- **Pros**:
  - Decouples **OS/storage/PG cutover risk** from **CI/CD pipeline rewrite risk** (you don't debug 10 repo CI migrations on the same day you rebuild the Supermicro!).
  - Preserves existing Komodo definitions until every migrated service passes its proof checks.
- **Cons / Risks**:
  - Adds one extra migration wave after OS cutover (risk of leaving Komodo around longer than intended if not time-boxed).

---

## 3. Recommended Next Step Before Deciding

1. Finish live host discovery (`scripts/discovery/discover-truenas.sh`) to verify whether Komodo holds any host-only env overrides or stacks missing from Git.
2. Pick **one representative workload** (`airwave` is ideal: public ALB route + LAN UI + IoT VLAN media stream + `/mnt/apps/shares/public/Music` mount + SQLite state + `ahara-trust` Roles Anywhere, and **does not** risk locking out `sulion`/`with-cred` during testing).
3. Prototype the chosen candidate (Option A vs. B vs. C) on `airwave` against a NixOS VM or staging target and verify:
   - versioned deploy by immutable SHA,
   - idempotent no-op re-apply / empty follow-up plan,
   - upgrade + rollback,
   - recovery after cold reboot,
   - persistent state outside app replacement,
   - port reachability from allowed vs. disallowed VLANs.
