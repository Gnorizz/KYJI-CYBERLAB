# ADR 005 — Phase 5: First Real Operations

- **Status:** Accepted (Phase 5 Complete — pending Windows/Docker desktop verification checkpoint)
- **Date:** 2026-12-22
- **Scope:** Phase 5 only (First Real Operations). Phase 6+ features are explicitly excluded.

## Context

Phases 1–4 delivered the hardened Electron desktop shell, SQLite persistence (`001`–`004`), the central `ExecutionBroker` with default-deny scope enforcement and single-use approvals, the `DockerLabProvider` Cyber Range Engine, and the data-driven Mission & Challenge Engine.

Phase 5 introduces **first bounded, real operational tooling** executed strictly inside verified, KYJI-owned, running, internally isolated lab containers — without creating a Windows host terminal, generic subprocess IPC, auto-installers, or arbitrary command execution.

## Decisions

### 1. Composite `PlatformExecutionAdapter` Behind One `ExecutionBroker`
- `electron/operations/platform-execution-adapter.ts` unifies Phase 3 `lab-lifecycle` dispatch (`RangeLifecycleExecutionAdapter`) and Phase 5 bounded operational categories (`network-discovery`, `enumeration`, `web-assessment`, `inspect`, `health-check`) behind Phase 2's single `ExecutionBroker`.
- Deferred operation categories (`defensive-query`, `evidence-read`) continue to fail closed (`executionTruth: 'not-executed'`).
- There is **zero host execution fallback** anywhere in the execution path.

### 2. Five Narrow, Bounded Operational Tools
Managed by the trusted main-process `ToolRegistry` (`electron/operations/tool-registry.ts`):
1. **`network-discovery`** — Bounded ICMP/host probe across up to 32 IPs inside a `/24` or smaller private lab CIDR. IPs are passed strictly via positional argv (`"$@"`) to `sh -c`, never interpolated into script text.
2. **`service-enumeration`** — Bounded TCP port reachability and optional banner probe across up to 16 explicitly allowlisted lab ports (using in-container `nc`).
3. **`http-inspection`** — Non-destructive `GET`/`HEAD` request via in-container `curl` without `-L` (no automatic redirect following). `isRedirectUrlInScope()` inspects `Location` headers and flags out-of-scope redirects as blocked.
4. **`dns-inspection`** — Bounded single DNS lookup (`dig` or `nslookup`) against an allowlisted lab resolver IP and port.
5. **`web-security-check`** — Non-destructive security header, cookie flag (`HttpOnly`, `Secure`, `SameSite`), and cleartext-HTTP hygiene check distinguishing `confirmed`, `potential`, `inconclusive`, and `unavailable` findings.

### 3. Honest Availability & Zero Auto-Installation
- `ToolCapabilityService` (`electron/operations/capability.service.ts`) reports explicit states: `available`, `dependency-missing`, `provider-unsupported`, `lab-stopped`, `target-stopped`, `policy-blocked`, `isolation-unverified`, `target-capability-missing`, and `unavailable`.
- KYJI **never** auto-pulls Docker images and **never** auto-installs packages inside containers. Missing runtime utilities are reported honestly with manual guidance.

### 4. Container-Bound Scoped Execution (`runScopedOperation`)
- `LabProvider.runScopedOperation?()` (`electron/range/provider.ts`) and `DockerLabProvider.runScopedOperation()` (`electron/range/docker-provider.ts`) use an internal-only `'scoped-exec'` runner operation (never exposed via IPC).
- Before invoking `docker exec` (`shell: false`, fixed argv array, bounded timeout `<=25s`, bounded output `<=64 KB`), the provider independently verifies:
  1. KYJI ownership labels (`kyji.cyberlab.managed=true`, matching `lab_id` and `target_id`).
  2. Target container state is `running`.
  3. Attached network has `internal === true`.

### 5. Isolated Lab Diagnostic Session Foundation
- `LabSessionService` (`electron/operations/lab-session.service.ts`) replaces any temptation to expose a Windows host terminal with a strictly container-bound, read-only diagnostic session foundation.
- Allowlist only: `whoami`, `id`, `pwd`, `hostname`, `uname`, `date`, `ps`, `ip`, `ss`, `ls`.
- Rejects shell metacharacters, piping, redirection, and non-allowlisted commands before invoking the provider.
- Enforces max **2 concurrent active sessions**, **10-minute lifetime**, and **64 KB total output ceiling**.
- Automatically invalidates active sessions on lab `stop`, `restart`, `remove`, topology revision drift, expiry, or startup reconciliation.

### 6. Additive SQLite Schema v5 & Evidence Provenance Limits
- Migration `005_operational_tools` adds: `operational_runs`, `operational_evidence`, `discovered_hosts`, `observed_services`, `lab_sessions`, and `lab_session_events`.
- `OperationEvidenceStore` enforces `trust_class = 'tool-observation'`, applies secret redaction before hashing/persistence, caps payloads at **32 KB**, and records SHA-256 `content_hash`.
- **Documented trust limitation:** Local SQLite evidence and audit tables (even with SHA-256 hashes and append-oriented triggers on `security_audit_events`) are **not** cryptographically tamper-proof or externally trusted forensic storage against an OS administrator with local disk access.

### 7. Narrow IPC Expansion & Mission Engine Integration
- `IPC_API_VERSION` bumped to `1.4.0`: **13 new narrow channels** (`kyji:v1:ops:*` ×9, `kyji:v1:session:*` ×4) → **48 total IPC channels**, **50 `window.kyjiAPI` keys**.
- Zero generic subprocess, shell, terminal, arbitrary exec, or filesystem IPC channels.
- Mission Engine adds `'tool-observation'` trust class, `'tool-operation-check'` interaction type, `'trusted-operation-evidence-check'` condition, and 2 new `docker-lab` starter missions (`mission-lab-discovery-enum`, `mission-lab-http-hygiene`) → **8 starter missions total** (5 `fixture-only`, 3 `docker-lab`).
- Workspaces `offensive-security` and `network-analysis` transition to `available` (**5 of 9 workspaces available**; packet capture/PCAP explicitly deferred to Phase 8).

### 8. Default Lab Scope Remains Strictest Default-Deny
- `RangeManagerService.createLab()` continues to initialize new labs with `allowedOperations: ['lab-lifecycle']`. Operational tool categories must be explicitly granted in the lab scope policy before running tools.

## Post-Phase-5 Windows / Docker Desktop Verification Checkpoint

Because AI Studio Linux containers do not provide a Windows desktop, display server, Electron native ABI runtime, or Docker daemon, the following steps **must** be executed manually on a Windows 10/11 x64 workstation with Docker Desktop before Phase 6 or release:

1. **v4 → v5 Migration Check:** Copy an existing Phase 4 SQLite database (`kyji-cyberlab.sqlite`), launch Phase 5, verify an automatic pre-migration backup (`schemaVersion: 4`) is created and all Phase 1–4 labs/missions/audit rows remain intact.
2. **Electron Native ABI:** Run `npm run rebuild:native` if Electron reports a `NODE_MODULE_VERSION` mismatch for `better-sqlite3`, then run `npm run dev:electron`.
3. **Hardened Startup & Preload Check:** Confirm no `require`/`process` exists in renderer DevTools and `Object.keys(window.kyjiAPI).length === 50`.
4. **Docker Detection:** Open Lab Manager; verify honest detection of Docker Desktop running vs. stopped, engine version, and capability enforcement flags.
5. **Lab Lifecycle & Scope:** Create, provision, and start a hardened lab with locally present images (`never-pull` confirmed); grant explicit Phase 5 operational categories in scope policy when testing live tools.
6. **Tool Availability Matrix:** Open Offensive Security and confirm honest capability states (`available`, `dependency-missing` for containers lacking `curl`/`dig`/`nc`, `lab-stopped`, `target-stopped`, `policy-blocked`).
7. **Live Discovery, Enumeration & HTTP Inspection:** Run each tool through the single-use approval review card; verify `executionTruth === 'real'`, redacted evidence rows with SHA-256 hashes, and discovered hosts/services populating Network Analysis.
8. **Out-of-Scope & Cancel/Timeout Behaviour:** Attempt an out-of-scope port (confirm `SCOPE_VIOLATION`), deny an approval, cancel a queued run, and verify timeout/missing-tool messaging without hanging the UI.
9. **Isolated Lab Diagnostic Session:** Open a session on a running target container, run `whoami`/`id`/`ip`, confirm `curl` or `whoami;id` is rejected, stop the lab, and confirm automatic session invalidation.
10. **Mission Engine Integration:** Start `mission-lab-discovery-enum` attached to the live lab and verify deterministic objective completion from persisted SQLite operational evidence.
11. **Windows Packaging:** Run `npm run package:win` (or `package:win:dir`), install/launch on Windows x64, and confirm clean startup and SQLite WAL persistence.
