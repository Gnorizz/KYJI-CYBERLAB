# ADR 003 — Phase 3: Cyber Range Engine

- **Status:** Accepted (Phase 3 Implemented)
- **Date:** 2026-12-22
- **Phase:** Phase 3 — Cyber Range Engine
- **Baseline Specifications:** `docs/01` through `docs/05`, ADR 001, ADR 002

## Context

Phase 1 established the hardened Electron desktop shell, SQLite persistence (`better-sqlite3`), and strict IPC boundaries. Phase 2 introduced the `ExecutionBroker`, trusted lab/target registries, default-deny scope policy, single-use approvals, job supervision, and append-oriented local SQLite security audit trail.

Phase 3 implements the **Cyber Range Engine** so KYJI CYBERLAB can define, validate, provision, monitor, stop, restart, reconcile, and safely remove isolated local laboratory environments without coupling the control plane to Docker, without falling back to host execution, and without blocking normal application startup when Docker is absent.

## Decisions

### 1. Provider Abstraction (`LabProvider`)
All lab-environment operations target the provider-agnostic `LabProvider` interface in `electron/range/provider.ts`. `DockerLabProvider` is the first concrete implementation; future approved providers (Hyper-V, VirtualBox) can implement the same interface without altering `RangeManagerService`, IPC contracts, or the Lab Manager UI.

### 2. Narrow Non-Shell Docker CLI Adapter (`docker-runner.ts`)
- Uses `node:child_process.execFile` with `shell: false`, `windowsHide: true`, fixed executable candidate resolution (`resolveDockerExecutable`), argument arrays only, bounded timeouts, bounded output buffers, and a minimal environment allowlist.
- Rejects any operation outside `ALLOWED_DOCKER_OPERATIONS` — explicitly excluding `pull`, `exec`, `run`, `build`, `compose`, and arbitrary subcommands.
- Rejects control characters (`\0`, `\n`, `\r`) inside every argument and redacts secrets from error output.
- Never auto-installs Docker, never runs Docker checks synchronously during Electron main-process startup, and never falls back to host execution when Docker is unavailable.

### 3. Network Isolation Policy & Limits
- Every lab receives a dedicated Docker bridge network created with `--internal` and an explicit private RFC1918 or ULA CIDR subnet (`allowInternet: false`, `allowHostNetwork: false`, `allowCrossLab: false`).
- Duplicate subnets across active/planned labs are rejected.
- Host networking (`--network host`), wildcard/public CIDRs, and publishing ports to `0.0.0.0` / `::` are strictly prohibited; any explicit port publishing may bind only to loopback (`127.0.0.1` / `::1`).
- **Known limitation:** On Windows/Docker Desktop with WSL2 or rootless networking, actual kernel-level packet isolation, `--internal` routing behaviour, and loopback port exposure MUST be verified live on Windows with Docker Desktop before claiming runtime isolation assurance.

### 4. Target Hardening & Image Trust Policy
- Defaults and mandatory invariants enforce `privileged: false`, `capDropAll: true` (`--cap-drop=ALL`), `noNewPrivileges: true` (`--security-opt=no-new-privileges:true`), and `readOnlyRootFs: true` with explicit bounded `/tmp` tmpfs when enabled.
- Host mounts reject Docker sockets (`docker.sock`, `docker_engine`), traversal (`..`), sensitive OS/user directories, UNC paths, and writable mounts by default.
- Image pull policy is strictly `never-pull`. Untagged images and `:latest` (without an immutable `sha256` digest) are rejected. Missing local images stop provisioning cleanly before creating any network or container.

### 5. Conservative Resource Limits & Honest Capability Reporting
- Laptop-safe defaults: `0.5 CPU`, `256 MB RAM`, `64 PIDs` per target; `maxContainers: 2`, `1.0 CPU`, `512 MB RAM`, `128 PIDs` per lab.
- Hard platform ceilings prevent accidental exhaustion (`maxContainersPerLab: 4`, `maxTotalCpuCoresPerLab: 2.0`, `maxTotalMemoryMbPerLab: 4096`, `maxTotalPidsPerLab: 1024`).
- Provider capabilities distinguish `enforced`, `supported-not-configured`, `unsupported`, and `unknown`. Provisioning fails closed if required isolation or CPU/memory/PID limits cannot be enforced.

### 6. Ownership Labels, Non-Destructive Reconciliation & Cleanup
- Every managed network and container is tagged with `kyji.cyberlab.*` labels (`managed=true`, `app=kyji-cyberlab`, `lab-id`, optional `target-id`, `resource-type`, `config-revision`, `created-at`).
- Every mutating provider operation and orphan deletion re-verifies live ownership labels directly from the provider before acting.
- Reconciliation is strictly non-destructive: it detects interrupted operations, missing resources, state mismatches, unverified ownership, and orphaned KYJI-labeled resources without auto-deleting anything.
- Partial provisioning triggers rollback of only resources created in that transaction; rollback or teardown failures preserve `cleanup_required` / `failed` states and open reconciliation issues truthfully.

### 7. Sole Authorisation Boundary (`ExecutionBroker`)
- `RangeLifecycleExecutionAdapter` bridges `ExecutionBroker` strictly to `operation === 'lab-lifecycle'`. Every other operation category (`network-discovery`, `enumeration`, `web-assessment`, `defensive-query`, `evidence-read`, `inspect`) fails closed with `not-executed` and remains deferred to Phase 5+.
- Raw CSPRNG single-use approval tokens stay strictly inside `RangeManagerService`'s ephemeral main-process `pendingTokens` map. They are never returned to the renderer, logged, or persisted to SQLite. Advancing `config_revision` invalidates pending approvals immediately.

### 8. Additive SQLite Schema Migration (`003_cyber_range_engine`)
- Extends schema v2 to v3 non-destructively (pre-migration backup automatically created on upgrades) by adding `managed_lab_configs`, `managed_target_configs`, `lab_networks`, `lab_images`, `managed_resources`, and `reconciliation_issues`.

## Security Assumptions & Known Limitations

- Phase 3 was implemented and verified via TypeScript, Vite/esbuild builds, static audits, and Vitest using a test-only `MockLabProvider` under `tests/fixtures/`.
- No real Docker daemon, Windows host, WSL2 kernel, Electron GUI, or Windows installer execution was available in this environment.
- Storage quotas (`storageQuotas`) depend on the underlying Docker storage driver and are honestly reported as `supported-not-configured` or `unsupported` unless enforced.
- Local SQLite audit storage remains append-oriented rather than tamper-proof against local administrators (carried forward from ADR 002).

## Deferred Decisions

- Mission engine and deterministic validation (Phase 4).
- Controlled lab terminal, tool adapters, and real offensive operations (Phase 5).
- Defensive monitoring and log ingestion (Phase 6).
- Hyper-V, VirtualBox, and multi-host VM ranges (Phase 7).
- Controlled image catalogue / signed image import workflows (later phases).
- Live Windows + Docker Desktop isolation, cgroup enforcement, and container stats verification (required when a Windows/Docker runtime is available).
