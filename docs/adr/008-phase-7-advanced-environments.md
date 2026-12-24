# ADR 008 — Phase 7: Advanced Environments, Multi-Host Networks & Virtual Machine Integration

**Status:** Accepted
**Date:** 2026-12-24
**Scope:** Phase 7 only (no Phase 8+ forensics, PCAP, threat-intel feeds, cloud sync, or autonomous AI orchestration).

## Context

Through Phases 1–6 (and Phase 5.1 remediation), KYJI CYBERLAB established a hardened Electron desktop shell, SQLite persistence (schema v7), the central `ExecutionBroker` with default-deny scope enforcement and single-use approvals, a Docker-backed single-host `RangeManagerService`, a data-only Mission & Challenge Engine (12 starter missions), five bounded operational tools plus Broker-gated diagnostic sessions, and a Defensive Security workstation.

Phase 7 extends the platform from single-host isolated labs into realistic **multi-host, multi-segment environments** with reusable starter templates, honest communication-rule reporting, transaction-scoped rollback and startup reconciliation, and an optional, strictly read-only **Virtual Machine Provider** detection layer (`Hyper-V` and `VirtualBox`).

## Decisions

### 1. Domain Model & Additive SQLite Schema v8

We keep the existing Phase 3 `managed_lab_configs` / `labs` / `targets` single-host tables completely intact and add **9 non-destructive tables** in `database/migrations/008_advanced_environments.ts`:

- `environments`: top-level multi-host record bound to a trusted `lab_id`, `provider_id`, template hash metadata, resource limits/estimates, 10-state lifecycle (`planned`, `provisioning`, `partially-provisioned`, `ready`, `degraded`, `stopping`, `stopped`, `failed`, `cleanup-required`, `recovery-required`), and monotonic `topology_revision` / `config_revision`.
- `environment_networks`: internal Docker segments (`isolated-internal`, `allow_internet = 0`, `allow_host_network = 0`, `allow_cross_lab = 0`) with explicit CIDR validation and ownership verification state.
- `environment_target_roles`: role assignment (`web-server`, `app-server`, `database`, `dns-server`, `gateway`, `monitoring`, `client`, `attacker-workstation`, `vulnerable-target`, `generic-linux`), explicit `multi_homed_authorized` flag, pinned image reference, resource limits, and hardening JSON.
- `environment_network_attachments`: explicit many-to-many target-to-segment attachment table (`is_primary`, IP address, verification state).
- `environment_comm_rules`: documented inter-segment/intra-segment communication intent with honest `enforcement_mode`.
- `environment_revisions`: append-oriented topology and configuration revision log.
- `environment_provisioning_runs`: lifecycle run history tracking steps, failures, and rollback outcomes.
- `vm_provider_states`: cached read-only Hyper-V / VirtualBox availability snapshots.
- `vm_registered_resources`: future-safe read-only VM inventory table (no automated VM creation or mutation in Phase 7).

### 2. Explicit Multi-Homing & Isolation Verification Policy

Single-host isolation checks (`verifyContainerIsolatedAttachment`) remain untouched for Phases 3–6. Multi-segment environments add `verifyContainerMultiSegmentAttachments` in `electron/range/policy.ts`:

- Every attached network must be KYJI-owned (`kyji.cyberlab.*` labels), belong to the exact same `lab_id`, and report `internal = true`.
- Prohibited Docker network modes (`host`, `bridge`, `default`, `none`, `container:*`, `service:*`) fail closed immediately.
- Attached network count must match expected topology exactly (zero unexpected extra attachments).
- Multi-homing is **denied by default**. Only roles in `MULTI_HOME_ALLOWED_ROLES` (`gateway`, `monitoring`, `app-server`) may request a second attachment, with explicit `authorizeMultiHoming: true`, capped at **2 same-lab internal networks**. Roles such as `database` cannot be multi-homed even if requested.
- Cross-lab target or network attachments, overlapping RFC1918 subnets, public subnets, and `:latest`/untagged images are rejected before persistence or execution.
- Any segment or attachment mutation bumps `topology_revision` and fires invalidation listeners (`sessions.invalidateForLab()`), ensuring stale approvals and diagnostic sessions cannot survive topology drift.

### 3. Honest Communication-Rule Enforcement Labels

Docker `--internal` bridges enforce **L2/L3 segment separation**, not automatic L4 iptables port filtering inside containers. Every persisted `environment_comm_rules` entry carries an explicit, honest enforcement label:

- `docker-segment-isolation`: `deny-segment` rule between two *distinct* verified internal Docker segments.
- `policy-only-unverified`: `allow-intent` or same-segment/port-level rules representing architectural design intent only — never claimed as an enforced OS firewall.
- `unavailable`: reserved when the provider cannot verify isolation.

### 4. Execution Broker Integration, Zero Auto-Pull, and Transaction-Scoped Rollback

All consequential multi-host lifecycle actions (`provision`, `start`, `stop`, `pause`, `resume`, `restart-target`, `remove`) route through `ExecutionBroker` -> `PlatformExecutionAdapter` -> `EnvironmentManagerService` using `operation: 'lab-lifecycle'` and single-use approvals (`raw approvalToken` held strictly in main-process memory):

- Provisioning creates internal networks and hardened containers in a `stopped` state (transition `provisioning -> stopped` is explicit in `ALLOWED_ENVIRONMENT_TRANSITIONS`), then runs live topology verification before succeeding.
- Missing local images fail closed (`not-executed`) with **zero auto-pull**.
- If provisioning fails mid-run, rollback deletes **only** the container/network IDs recorded in `this.runResources.get(jobId)` for that exact run in reverse order. Pre-existing or unowned resources are never touched. If rollback encounters an error, the environment enters `cleanup-required`.
- Startup reconciliation (`reconcileOnStartup()`) flags interrupted `provisioning`/`stopping` environments into `recovery-required` without auto-restarting containers or deleting unowned resources.

### 5. Optional Read-Only Virtual Machine Providers

`electron/environments/vm-providers.ts` defines a `VirtualMachineProvider` abstraction with two optional implementations:

- `HyperVProvider` (Windows fixed executable path, read-only status/VM discovery).
- `VirtualBoxProvider` (fixed `VBoxManage` path lookup, read-only version/VM discovery).

Both execute exclusively with `shell: false`, fixed executable paths, bounded timeouts, zero auto-installation, and zero VM/ISO downloads. When unavailable (e.g., non-Windows hosts or hosts without Hyper-V/VirtualBox enabled), they report honest `unavailable` status without blocking Docker environments or desktop startup.

### 6. Modest-Hardware Ceilings, Starter Templates & Missions

- Six validated starter templates (`electron/environments/templates.ts`) with pinned image tags, `storageMb: null`, SHA-256 content hashes, and resource estimates (`estimateEnvironmentResources()` with modest-hardware advisories for 8 GB / low-core laptops).
- Four Phase 7 Academy missions appended to `electron/mission/starter-missions.ts` (total **16**: 11 `fixture-only`, 5 `docker-lab`), preserving all 12 prior missions unchanged.
- IPC API bumped to `1.6.0` with 15 new `env*` channels (**90 total IPC channels**), guarded by sender/frame validation and strict Zod schemas.
- `LabManagerView.tsx` upgraded to 6 tabs (`Environments`, `Templates`, `Topology & Networks`, `VM Providers`, `Single-Host Labs`, `Recovery & Health`), preserving the entire existing Single-Host Labs UI intact.

## Verification Status

- **Automated-test verified (headless Linux container):** `typecheck`, `lint`, Vitest (`26` files / `161` tests passed), `vite build` + `build-electron.mjs`, and Playwright `--list` discovery.
- **Not runtime-verified in this environment:** Live multi-host Docker daemon networking (`--internal` bridges / `docker network connect`), Windows Hyper-V cmdlet execution, VirtualBox `VBoxManage` execution, and interactive Electron desktop GUI rendering.

## Deferred to Later Phases

- Automated VM creation, snapshot rollback, and ISO provisioning.
- Container-level / host-level L4 firewall (`iptables`/`nftables`) rule enforcement.
- Full digital forensics, disk imaging, advanced PCAP packet capture, threat-intel feeds, and cloud sync (Phase 8+).
