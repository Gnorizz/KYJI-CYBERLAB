# ADR 006 — Phase 5.1: Operational Security Remediation & Architecture Integrity

- **Status:** Accepted (Phase 5.1 Complete — verified via static inspection and unit/integration/security tests; awaiting live Docker Desktop / Windows desktop verification checkpoint)
- **Date:** 2026-12-22
- **Scope:** Phase 5.1 targeted security & correctness remediation only. Phase 6+ features are explicitly excluded.

## Context

A security and architecture review of Phase 5 identified three high-severity control-plane/isolation gaps and three correctness/honesty defects:

1. **Finding A — Network Discovery CIDR Containment:** `ScopePolicyService` evaluated `requestedHost` but did not strictly validate `requestedSubnetCidr` passed to `network-discovery`. `tool-runners.ts` enumerated IPs first and only dropped out-of-scope IPs rather than rejecting broader, public, mixed, or out-of-scope discovery CIDRs fail-closed.
2. **Finding B — Unbrokered Execution Bypasses:** `LabSessionService` called `provider.runScopedOperation()` directly for session execution without `ExecutionBroker` approvals or `ScopePolicyService` (`operation: 'inspect'`) enforcement, and `ToolCapabilityService` invoked hidden `sh -c ... KYJI_OK` container probes outside the Broker.
3. **Finding C — Live Docker Network Attachment Verification:** `DockerLabProvider.runScopedOperation()` checked `network.internal === true` on the expected network, but did not inspect the container's live `HostConfig.NetworkMode` and `NetworkSettings.Networks` to block `host`/`bridge`/`default`/`none`/`container:*`, detached containers, multi-homed containers, wrong networks, unowned networks, or malformed inspect payloads.
4. **Bug 3.1 — Discovery Confidence & Non-Response Semantics:** Non-zero `ping` results were labelled `down` / `reachable = false`, conflating filtered/unanswered ICMP packets with confirmed-offline hosts, and missing `ping` binaries silently looked like down hosts.
5. **Bug 3.2 — TLS Inspection Status & Verbose Handshake Parsing:** HTTPS inspections relied on non-verbose `curl` without explicit TLS state (`not-applicable-http`, `protocol-identified`, `unavailable`, `negotiation-failed`, `inconclusive`), and TLS handshake failures discarded structured diagnostic findings.
6. **Bug 3.3 — Honest Container Capability Reporting:** `ToolCapabilityService` inferred tool readiness from `sh` readiness rather than actual per-tool runtime dependencies (`ping`, `nc`, `curl`, `dig / nslookup`) and lacked an honest `'unknown'` state prior to observation.

## Decisions

### 1. Strict Private CIDR Containment (`Finding A`)
- Added `isCidrSubsetOf(childCidr, parentCidr)` and `isNonPublicCidr(rawCidr)` using exact `BigInt` bitwise masks in `electron/execution/network-matcher.ts`.
- Extended `ScopePolicyService.evaluate()` (`ScopeEvaluationRequest.requestedSubnetCidr`) and `ExecutionBroker` (`submitJob` / `executeAuthorisedJob`) to enforce private, single-family CIDR containment against `scope.allowedCidrs` BEFORE approval issuance and BEFORE execution.
- `OperationsManagerService` and `buildToolInvocation()` reject any discovery CIDR that is non-private, outside `lab.subnet_cidr`, or broader than `scope.allowedCidrs` (`SCOPE_VIOLATION`).

### 2. Zero Unbrokered Container Execution (`Finding B`)
- Extended `PlatformExecutionAdapter` with `bindSessionHandler()` dispatching `operation === 'inspect'` + `parameters.sessionAction ∈ {'open-session', 'command'}` to `LabSessionService.executeSessionFromBroker()`.
- Rewrote `LabSessionService` so both session open (`requestSessionOpen` -> `confirmSessionOpen`) and every allowlisted command (`requestSessionCommand` -> `confirmSessionCommand`) pass through `ScopePolicyService` (`operation: 'inspect'`) and `ExecutionBroker` single-use approvals, with raw tokens kept strictly in main-process memory.
- Replaced IPC channels `sessionOpen` / `sessionSendCommand` with `sessionRequestOpen`, `sessionConfirmOpen`, `sessionRequestCommand`, and `sessionConfirmCommand` (**50 total IPC channels**, **52 `window.kyjiAPI` keys**).
- Removed all `runScopedOperation()` (`KYJI_OK`) probes from `ToolCapabilityService`. Capability checks execute zero container commands and inspect live policy, container ownership/attachment, and observed run history at exact `(topology_revision, target_identity_revision)`.

### 3. Live Container Network Attachment Enforcement (`Finding C`)
- Added `networkMode`, `attachedNetworks`, and `networkMetadataValid` to `ProviderResourceSummary` (`electron/range/provider.ts`).
- Implemented `verifyContainerIsolatedAttachment()` (`electron/range/policy.ts`) enforcing `HostConfig.NetworkMode` allow/deny checks (blocking `host`, `bridge`, `default`, `none`, `container:*`, `service:*`), `network.internal === true`, network KYJI ownership labels, exactly 1 attached network matching the expected isolated lab network, and fail-closed rejection on missing or malformed inspection JSON.
- Enforced across `DockerLabProvider.inspectTarget()` / `runScopedOperation()`, `MockLabProvider`, `ToolCapabilityService`, `OperationsManagerService`, and `LabSessionService`.

### 4. Discovery Confidence, TLS Reporting & Capability Honesty (`Bugs 3.1, 3.2, 3.3`)
- **Additive DB Migration `006_phase5_1_remediation`:** Adds `probe_outcome` column to `discovered_hosts` (`icmp-response-received`, `no-icmp-response`, `probe-timed-out`, `probe-dependency-missing`, `probe-execution-failed`) and backfills existing rows without altering migrations `001`–`005` (**SQLite schema v6**).
- **`network-discovery`:** Detects missing `ping` (`PROBE_TOOL_MISSING|ping`) -> run status `'unavailable'`; maps explicit ping exit codes (`0`/`1`/`124`/`142`); sets `confidence: 'inconclusive'` when `0` ICMP responses arrive and never claims hosts are confirmed offline.
- **`http-inspection` & `web-security-check`:** Passes `-v` for HTTPS `curl` calls, parses `tlsStatus` & `tlsProtocol`, records `tls-metadata-inconclusive` when verbose TLS metadata is absent, and preserves `tls-negotiation-failed` findings with `status: 'completed'`.
- **`ToolCapabilityService`:** Adds `'unknown'` state before container binaries are observed at the active revisions and reports per-tool `requiredRuntimeTools` (`ping`, `nc`, `curl`, `dig / nslookup`) honestly.

### 5. Dependency Audit & Remaining Residual Risk
- Production dependency audit (`npm audit --omit=dev`) identifies 1 moderate transitive advisory: `semver@7.7.4` (`GHSA-rfgr-cjwv-66j6`, ReDoS in range parsing), pulled via `better-sqlite3 -> prebuild-install -> node-abi -> semver` (native addon prebuild installer only; unused in KYJI runtime execution). Non-breaking lockfile resolution holds `semver` at `7.7.4` due to upstream packaging constraints (`electron-builder` / `node-abi`).
- Full dev+prod audit advisories in `electron@39.8.10`, `extract-zip`, `minimatch`, `plist`, and `tar` are build/packaging/dev-tooling transitive dependencies requiring upstream major upgrades (`electron@45.x` / `electron-builder` changes); documented transparently rather than masked.

## Post-Phase-5.1 Verification Checkpoint (Windows / Live Docker Desktop)
Repeat live Docker and Windows desktop runtime verification from ADR 005 on a Windows 10/11 x64 host with Docker Desktop running:
1. Verify v5 -> v6 SQLite migration with pre-migration backup (`schemaVersion: 5`) and `discovered_hosts.probe_outcome` backfill.
2. Verify `window.kyjiAPI` exposes 52 keys (`IPC_CHANNELS` count = 50) in hardened Electron runtime.
3. Verify live `network-discovery` with unreachable IPs vs missing `ping`, live HTTPS `-v` TLS protocol extraction & handshake failures, `'unknown'` -> observed tool capability transitions, and Broker-gated approval prompts for opening sessions and executing allowlisted session commands.
