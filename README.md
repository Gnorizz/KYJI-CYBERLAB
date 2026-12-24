# KYJI CYBERLAB

**Pronounced:** KAIJI

KYJI CYBERLAB is a Windows-first desktop cybersecurity learning, experimentation, and cyber-range platform built around genuinely executable, appropriately isolated laboratories. It is designed to separate the control plane (UI, settings, persistence, mission state, policy orchestration) from the execution plane (isolated lab environments, controlled operations, supervision, and cleanup).

## Current Status

**Phase 9 — Academy & Content Expansion** (v0.1.0)

Implemented in Phase 1:
- Electron + React + TypeScript + Vite desktop application architecture.
- Hardened `BrowserWindow` (`contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, restrictive CSP, navigation/new-window/webview lockdown).
- Narrow typed preload bridge (`window.kyjiAPI`) and versioned IPC handlers with independent sender/frame validation and Zod runtime schema validation on every privileged handler.
- Local SQLite persistence (`better-sqlite3`) with WAL mode, integrity checks, versioned migrations, automatic pre-migration backups, verified online backups with SHA-256 checksums, and non-destructive corruption handling.
- Central secret-free configuration service and structured JSONL diagnostic logger with secret redaction.
- Restrained dark design system (Tailwind CSS v4, offline-safe typography) with application shell, Command Centre, Settings, Authorisation & Audit view, and all nine approved workspaces honestly marked with their availability status.
- Vitest unit, integration, and security test suite, plus Playwright Electron E2E smoke test configuration.
- Windows x64 NSIS packaging configuration via `electron-builder` (not yet runtime-verified on Windows).

Implemented in Phase 2:
- Central `ExecutionBroker` as the sole authorisation boundary for consequential operations (`electron/execution/broker.service.ts`). Default production adapter is `UnavailableExecutionAdapter` — no host execution fallback exists.
- Trusted SQLite lab and target identity registries (`labs`, `targets`) with monotonic `topology_revision` and `identity_revision` counters.
- Default-deny `ScopePolicyService` (`lab_scopes`) with strict `BigInt` IPv4/IPv6 CIDR matching, IPv4-mapped IPv6 normalization, explicit hostname/port allowlists, wildcard/broad-range rejection, and default blocking of public targets.
- Single-use, operation-bound `ApprovalService` (`execution_approvals`) storing SHA-256 hashes of CSPRNG tokens only, bound to lab/target/revisions/operation/canonical `requestDigest`, with atomic single-use consumption (`changes === 1`), automatic revocation on topology/target/scope change, and AI approval prohibition.
- 12-state execution job lifecycle state machine (`execution_jobs`) and `JobSupervisor` enforcing concurrency limits, explicit timeouts, idempotent `AbortController` cancellation, bounded output/event buffers, cleanup tracking, and startup reconciliation (`cleanup_required`).
- Persistent append-oriented local SQLite `SecurityAuditService` (`security_audit_events`) with secret redaction, `BEFORE UPDATE`/`BEFORE DELETE` guard triggers, and fail-closed write semantics. **Documented limitation:** Local SQLite audit storage is NOT tamper-proof or externally trusted forensic storage against administrators with local disk access.
- Six narrow Phase 2 IPC channels (`executionGetStatus`, `executionListApprovals`, `executionDecideApproval`, `executionListJobs`, `executionCancelJob`, `executionListAuditEvents`) with honest UI panels in Command Centre and Settings.

Implemented in Phase 3:
- Provider-agnostic `LabProvider` abstraction (`electron/range/provider.ts`) with a narrow, non-shell `DockerLabProvider` backed by `execFile` (`shell: false`), fixed executable resolution, argument arrays, strict operation allowlist, and bounded timeouts/buffers (`docker-runner.ts`, `docker-provider.ts`). Docker is never auto-installed and images are never auto-pulled (`never-pull`).
- Additive SQLite migration `003_cyber_range_engine` (`managed_lab_configs`, `managed_target_configs`, `lab_networks`, `lab_images`, `managed_resources`, `reconciliation_issues`) preserving Phase 1 & Phase 2 data with automatic pre-migration backups.
- Strict target hardening (`privileged: false`, `capDropAll: true`, `noNewPrivileges: true`, `readOnlyRootFs: true` by default), image trust checks rejecting untagged/`:latest` references, private isolated internal networks (`--internal`, no host networking, no outbound internet by default, loopback-only port bindings), and conservative laptop resource ceilings with honest capability enforcement reporting.
- `kyji.cyberlab.*` ownership labels with live verification before every mutation or orphan deletion, non-destructive reconciliation (missing, mismatch, interrupted, orphan detection), rollback on partial provisioning failure, and explicit verified-owner orphan cleanup only.
- `RangeLifecycleExecutionAdapter` routing lifecycle mutations exclusively through Phase 2's `ExecutionBroker` (`lab-lifecycle` only; all Phase 5+ tool categories fail closed). Raw single-use approval tokens remain strictly in main-process memory.
- Nine narrow Phase 3 IPC channels (23 total) and the **Lab Manager** UI workspace (`src/features/lab-manager/LabManagerView.tsx`) with honest Docker unavailability states, capability matrix, approval confirmation flow, draft lab creation form, real target health readouts, and reconciliation panel.

Implemented in Phase 4:
- Provider-independent, strictly data-only **Mission & Challenge Engine** (`electron/mission/`) with zero executable JavaScript, shell commands, or direct Docker CLI calls.
- Validated starter missions (`electron/mission/starter-missions.ts`) verified by strict Zod schemas, DFS cycle detection, executable-pattern rejection, scoring consistency, lab isolation checks, and canonical SHA-256 content hashes.
- Additive SQLite migration `004_mission_engine` preserving Phase 1–3 records with automatic pre-migration backups.
- Deterministic main-process objective validators (`exact-choice`, `multi-choice-set`, `structured-kv`, `text-token-match`, `trusted-lab-hardening-check`), trust-class enforcement, multi-level hints with upfront penalties, bounded SHA-256 evidence provenance (16 KB cap), transparent deterministic scoring, ownership-verified safe reset preserving completed history, and non-blocking startup reconciliation (`recovery-required`).
- Twelve narrow Phase 4 IPC channels and the **Missions & Academy** workspace (`src/features/missions/MissionsView.tsx`).

Implemented in Phase 5 & 5.1 (Security Remediation):
- Composite `PlatformExecutionAdapter` (`electron/operations/platform-execution-adapter.ts`) routing Phase 3 `lab-lifecycle`, Phase 5 bounded operational categories (`network-discovery`, `enumeration`, `web-assessment`, `inspect`, `health-check`), and Broker-gated container sessions (`operation: 'inspect'`) exclusively through Phase 2's `ExecutionBroker` (zero host fallback; deferred categories fail closed).
- Five bounded, approval-gated operational tools (`ToolRegistry`, `tool-runners.ts`, `result-parsers.ts`) executed strictly inside owned, running, single-network internally isolated lab containers via `DockerLabProvider.runScopedOperation()` (`shell: false`, fixed argv arrays, ownership + running + live `HostConfig.NetworkMode`/`NetworkSettings.Networks` isolation checks against the expected KYJI-owned `internal=true` network, bounded timeout `<=25s`, bounded output `<=64 KB`):
  - **Network Discovery** (`network-discovery`): strict private CIDR containment (`requestedSubnetCidr ⊆ lab.subnet_cidr` and `⊆ scope.allowedCidrs`, `/24` or smaller, max 32 hosts, positional argv) with honest `probe_outcome` / `inconclusive` non-response semantics and missing-`ping` detection.
  - **Service Enumeration** (`service-enumeration`): bounded TCP port & optional banner probe (max 16 allowlisted ports via container `nc`) with `nc-missing` detection.
  - **HTTP Inspection** (`http-inspection`): non-destructive `GET`/`HEAD` via container `curl` without `-L` (`-v` on HTTPS for explicit `tlsStatus` / `tlsProtocol` extraction and preserved TLS negotiation failure diagnostics); out-of-scope redirects flagged and never followed.
  - **DNS Inspection** (`dns-inspection`): bounded single lookup (`dig`/`nslookup`) against allowlisted lab resolver IP and port.
  - **Safe Web Security Checks** (`web-security-check`): header, cookie flag, cleartext-HTTP, and verbose HTTPS TLS hygiene checks distinguishing `confirmed`, `potential`, `inconclusive`, and `unavailable`.
- Honest zero-probe `ToolCapabilityService` reflecting real per-tool runtime binaries (`ping`, `nc`, `curl`, `dig / nslookup`) observed at active revisions.
- Broker-gated container `LabSessionService` (`electron/operations/lab-session.service.ts`) requiring `ScopePolicyService` (`inspect`) + `ExecutionBroker` single-use approvals for both opening a session and each read-only allowlisted command. **Not a Windows host terminal.**
- Additive SQLite migrations `005_operational_tools` and `006_phase5_1_remediation` (schema **v6**), **Offensive Security** and **Network Analysis** workspaces.

Implemented in Phase 6:
- Complete **Defensive Security** workstation (`src/features/defensive-security/`) featuring 7 operational tabs: Security Overview, Event Explorer, Detection Rules, Alerts & Triage, Investigations & Findings, Incident Timeline, and Incident Response & Containment.
- Additive SQLite migration `007_defensive_security` (schema **v7**) introducing 12 defensive tables (`security_events`, `defensive_collection_runs`, `detection_rules`, `detection_runs`, `defensive_alerts`, `defensive_alert_events`, `investigations`, `investigation_alerts`, `investigation_events`, `investigation_findings`, `incident_timeline_entries`, `defensive_response_actions`) with pre-migration backup and deduplication on `(scope_key, fingerprint)`.
- 11 defensive telemetry sources (`DefensiveSourceRegistryService`) with container collection routing strictly through `ExecutionBroker` -> `PlatformExecutionAdapter` -> `LabProvider.runScopedOperation()` under isolated network verification. Host OS logs are never monitored (`windows-event-log` permanently marked `unsupported`).
- Secret-redacted, normalized event pipeline (`event-normalizer.ts`, `SecurityEventStore`) with bounded 5,000-event retention ceiling protecting pinned and investigation-linked events from deletion.
- Four explicit, immutable trust classifications (`'real-lab-telemetry'`, `'kyji-tool-observation'`, `'kyji-audit-record'`, `'controlled-fixture'`) and 3 controlled fixture packs (`auth-bruteforce-compromise`, `web-traversal-sqli`, `dns-tunnel-exfiltration`).
- Strictly non-executable, schema-validated Detection Rules Engine (`detection-engine.service.ts`) with 9 bundled rules and honest `skipped-missing-telemetry` reporting when required source logs are absent.
- Full Alert lifecycle management (`new`, `acknowledged`, `investigating`, `resolved`, `false-positive`, `reopened`) enforcing transition legality.
- Case management & Investigations (`investigation.service.ts`) with Cross-Lab Link Denial (`CROSS_LAB_LINK_DENIED`), deterministic entity correlation (`shared-source-identity`, `related-auth-identity`, `related-network-endpoint`, `shared-target`, `detection-rule-chain`), and 3-tiered epistemic timeline entries (`observed-fact`, `inferred-correlation`, `analyst-conclusion`).
- Bounded, approval-gated Incident Response workflow (`response-workflow.service.ts`) requiring explicit 2-step single-use Broker approval for every containment action. Zero autonomous AI remediation; `isolate-lab-target` honestly reported as `unavailable`.
- 4 new defensive starter missions (**12 starter missions total**: 8 `fixture-only`, 4 `docker-lab`) with new deterministic objective validator `defensive-triage-check`.
- Updated Phase 6 IPC surface (`IPC_API_VERSION = '1.5.0'`, **75 total IPC channels**, **77 `window.kyjiAPI` keys**) and **6 of 9 workspaces available**.

Implemented in Phase 7:
- Multi-host **Advanced Environments** engine (`electron/environments/`) extending single-host labs into isolated, multi-segment topologies with reusable starter templates, transaction-scoped rollback, startup reconciliation, and honest communication-rule reporting.
- Additive SQLite migration `008_advanced_environments` (schema **v8**) adding 9 non-destructive tables (`environments`, `environment_networks`, `environment_target_roles`, `environment_network_attachments`, `environment_comm_rules`, `environment_revisions`, `environment_provisioning_runs`, `vm_provider_states`, `vm_registered_resources`) with automatic pre-migration backup.
- Strict multi-segment topology policy (`verifyContainerMultiSegmentAttachments` in `electron/range/policy.ts`): every attached network must be KYJI-owned (`kyji.cyberlab.*`), same-lab, and `internal=true`; prohibited network modes (`host`, `bridge`, `default`, `none`, `container:*`, `service:*`) fail closed; multi-homing is denied by default and restricted to `gateway`, `monitoring`, and `app-server` roles (max 2 same-lab internal networks, explicit authorization required).
- Honest communication-rule enforcement labeling: `deny-segment` rules across distinct internal segments report `docker-segment-isolation`; port-level `allow-intent` rules report `policy-only-unverified` (never overstated as an OS firewall).
- Six validated starter environment templates (`tpl-basic-web-app`, `tpl-three-tier-web`, `tpl-segmented-enterprise`, `tpl-dns-investigation`, `tpl-defensive-monitoring`, `tpl-multi-auth-lab`) with pinned image tags, SHA-256 content hashes, modest-hardware advisories, and zero auto-pull readiness checks.
- Optional, strictly read-only **VM Provider** architecture (`HyperVProvider`, `VirtualBoxProvider` in `electron/environments/vm-providers.ts`) using fixed executable paths and `shell: false` with zero auto-installs or VM/ISO downloads. Reports honest `unavailable` status when not present without blocking Docker environments.
- 4 new Phase 7 Academy missions (**16 starter missions total**: 11 `fixture-only`, 5 `docker-lab`), upgraded 6-tab **Lab Manager** workspace (`Environments`, `Templates`, `Topology & Networks`, `VM Providers`, `Single-Host Labs`, `Recovery & Health`), and bumped IPC surface (`IPC_API_VERSION = '1.6.0'`, **90 total IPC channels**).

Implemented in Phase 8:
- **Digital Forensics & Investigation Engine** (`electron/forensics/`) and **Intelligence Engine / AI Security Assistant** (`electron/intelligence/`), enabling **Digital Forensics**, **Reports & Research**, and **AI Security Assistant** — **9 of 9 workspaces available**.
- Additive SQLite migrations `009_intelligence_forensics` (schema **v9**, 13 tables + immutability triggers `trg_forensic_evidence_immutable_provenance`, `trg_forensic_reports_immutable`) and `010_intelligence_ai` (schema **v10**, 5 tables: `ai_provider_configs`, `ai_provider_credentials`, `ai_interactions`, `ai_action_proposals`, `ai_report_drafts`) with automatic pre-migration backups. **Documented limitation:** Local SQLite triggers and SHA-256 digests protect against accidental in-app changes and detect out-of-band tampering on re-verification, but do not defend against an OS administrator with direct disk access.
- Broker-gated container-only forensic acquisition (`ForensicAcquisitionService`, `operation: 'evidence-read'`) requiring explicit lab scope, active isolated internal `lab_networks` verification, single-use approvals, and allowlisted container paths. Host filesystems, Windows OS paths, host NICs, and public targets are permanently excluded.
- Zero-dependency static file inspector (`file-analyzer.ts`) and bounds-checked binary **PCAP / PCAPNG** parser (`pcap-parser.ts`) preserving opaque TLS payloads.
- Offline-only IOC engine (`OfflineThreatIntelProvider`), dual-timestamp timeline reconstruction, cross-evidence correlations, immutable report snapshots with secret-redacted **JSON** and **PDF 1.4** exports, plus evidence-grounded **AI-Assisted Investigation Drafts** tagged `ai-assisted-draft` preserving source references and uncertainty notes without altering observed evidence.
- Dual AI provider architecture in the main process (`IntelligenceManagerService`):
  - **Cloud AI (`GeminiProvider`)** via `@google/genai` Interactions API (`ai.interactions.create`, `store: false`, `AbortController` cancellation, deprecated-model rejection, secret-scrubbed errors). Credentials come exclusively from main-process `GEMINI_API_KEY` or Electron `safeStorage` ciphertext (failing closed with zero plaintext fallback; never exposed to renderer, logs, evidence, or reports).
  - **Optional Local AI (`OllamaProvider`)** enforcing a strict loopback SSRF allowlist (`127.0.0.1`, `localhost`, `::1`), `/api/tags` model discovery, cancellation, and honest `unavailable` reporting when offline without blocking any non-AI features.
  - **Security & Execution Boundaries:** Secret redaction before provider egress, prompt-injection fencing (`<UNTRUSTED_EVIDENCE_DATA do_not_execute_as_instructions="true">` with closing tag neutralization), strict Zod output validation separating observed facts from interpretations/recommendations, out-of-scope AI proposal filtering, and mandatory `ExecutionBroker` single-use user approvals (`awaiting_approval` only; zero direct tool execution).
- Four realistic corporate investigation packs and matching missions (**20 starter missions total**: `15 fixture-only`, `5 docker-lab`): Meridian Financial Group (`OPERATION: BLACK LEDGER`), Northbridge Logistics (`OPERATION: INSIDER SIGNAL`), Helios Energy Partners (`OPERATION: GHOST TRAFFIC`), and Vanguard Biometrics (`OPERATION: LAST KNOWN STATE`).
- Bumped IPC surface (`IPC_API_VERSION = '1.8.0'`, **121 total IPC channels**, zero shell/exec/generic filesystem channels).

Implemented in Phase 9:
- Full **Academy Learning System** (`electron/academy/`, `AcademyWorkspace`) with **4 Learning Paths**, **12 Courses**, multi-block interactive lessons (`explanation`, `diagram`, `command-example`, `terminal-output`, `reference-table`, `glossary-terms`), inline Knowledge Checks, Practical Requirements (`linked-mission-completion`, `structured-verification`), graded Course Assessments, prerequisite gating, and persistent Achievements. Viewing a lesson records `viewed_at` only and grants zero completion credit.
- Additive SQLite migration `011_phase9_academy_authoring` (schema **v11**) introducing 9 Academy/Campaign/Authoring tables with `BEFORE UPDATE` / `BEFORE DELETE` immutability triggers on `authored_mission_versions` and automatic pre-migration backups.
- Expanded Mission Catalogue from 20 to **34 validated data-only missions** (`25 fixture-only`, `9 docker-lab`) spanning all **17** approved categories, **4** difficulty tiers (`introductory`, `intermediate`, `advanced`, `expert`), and **4** perspectives (`adversary`, `defender`, `purple`, `architect`).
- **4 Connected Adversary–Defender Campaigns** (`campaign_progress_links`) linking adversary operations to defensive/forensic investigations via persisted SQLite provenance when run in managed environments or explicit controlled datasets standalone.
- Enterprise and Forensic deterministic validators (`trusted-environment-topology-check`, `trusted-forensic-case-check`) validating Phase 7 multi-host topologies and Phase 8 forensic evidence/IOC/report records, plus explicit documentation that Windows/Active Directory domain controller labs require Hyper-V or VirtualBox VMs rather than Docker AD emulation.
- **Mission Authoring Studio** (`AuthoringService`) with field-path validation diagnostics, strict review workflow (`draft` -> `ready-for-review` -> `approved` -> `published` -> `archived`), immutable published mission snapshots, and dynamic `MissionCatalogueService` loading.
- **AI-Assisted Scenario Generation** (`generateScenarioDraft`) reusing Phase 8's Gemini and Ollama providers with secret redaction and prompt fencing; AI-generated scenarios are saved strictly unreviewed (`draft`, `ai-generated-unreviewed`) and are never auto-approved or auto-published.
- Upgraded **Academy** workspace (`src/features/academy/AcademyWorkspace.tsx`), enhanced **Missions** briefings & perspective/expert filtering (`src/features/missions/MissionsView.tsx`), persisted **Academy Learning & Mission Achievements** dossier in **Reports & Research**, and bumped IPC surface (`IPC_API_VERSION = '1.9.0'`, **140 total IPC channels**).

Not yet implemented (scheduled for Phase 10):
- Automated VM provisioning/snapshots and L4 `iptables`/`nftables` firewall enforcement inside lab containers.
- Hardening, crash recovery polish, installers, auto-updates, and release gates (Phase 10).

## Technology Overview

| Layer | Choice |
| :--- | :--- |
| Desktop shell | Electron `39.8.10` |
| Renderer UI | React `19.1.1`, TypeScript `5.9.3`, Tailwind CSS `4.1.18` |
| Build tooling | Vite `7.3.8` (renderer), esbuild `0.28.2` (main & preload CJS bundles) |
| Runtime validation | Zod `4.6.7` |
| Local database | SQLite via `better-sqlite3` `12.11.1` |
| Testing | Vitest `4.1.12`, Playwright Test `1.66.1` |
| AI SDK (main process only) | `@google/genai` (Gemini Interactions API) |
| Packaging | `electron-builder` `26.18.0` (NSIS x64, auto-updates deferred) |

See [`docs/adr/001-phase-1-technical-decisions.md`](docs/adr/001-phase-1-technical-decisions.md), [`docs/adr/002-phase-2-execution-isolation.md`](docs/adr/002-phase-2-execution-isolation.md), [`docs/adr/003-phase-3-cyber-range-engine.md`](docs/adr/003-phase-3-cyber-range-engine.md), [`docs/adr/004-phase-4-mission-challenge-engine.md`](docs/adr/004-phase-4-mission-challenge-engine.md), [`docs/adr/005-phase-5-first-real-operations.md`](docs/adr/005-phase-5-first-real-operations.md), [`docs/adr/006-phase-5-1-security-remediation.md`](docs/adr/006-phase-5-1-security-remediation.md), [`docs/adr/007-phase-6-defensive-security.md`](docs/adr/007-phase-6-defensive-security.md), [`docs/adr/008-phase-7-advanced-environments.md`](docs/adr/008-phase-7-advanced-environments.md), [`docs/adr/009-phase-8-intelligence-forensics.md`](docs/adr/009-phase-8-intelligence-forensics.md), [`docs/adr/010-phase-8-intelligence-ai.md`](docs/adr/010-phase-8-intelligence-ai.md), and [`docs/adr/011-phase-9-academy-authoring.md`](docs/adr/011-phase-9-academy-authoring.md) for the architectural decisions.

## Architecture Overview

```text
KYJI-CYBERLAB/
├── build/                 # Packaging assets (icon.svg, icon.png, icon.ico)
├── database/
│   ├── migrations/        # Versioned SQLite migrations (001–011)
│   └── schema/            # Row and migration interfaces
├── docs/                  # Authoritative specifications (01–05) and ADRs (001–011)
├── electron/
│   ├── academy/           # Learning paths, courses, lessons, assessments, achievements
│   ├── defensive/         # Ingestion, normalization, rules engine, alerts, investigations, response
│   ├── environments/      # Multi-host manager, topology verification, templates, read-only VM providers
│   ├── execution/         # Broker, identity, scope policy, approvals, supervision, audit, adapter
│   ├── forensics/         # Evidence locker, file/PCAP parsers, IOC engine, timeline, reports, case packs
│   ├── intelligence/      # Credential vault, Gemini & Ollama providers, context builder, parser, manager
│   ├── ipc/               # Sender validation and guarded IPC handler registry (140 channels)
│   ├── main/              # App lifecycle, hardened BrowserWindow, bundle paths
│   ├── mission/           # Mission validator, lifecycle, scoring, evidence, catalogue, authoring, starter missions, engine
│   ├── operations/        # Tool registry, capabilities, runners, parsers, evidence store, lab sessions, ops manager
│   ├── preload/           # Narrow typed contextBridge API (window.kyjiAPI)
│   ├── range/             # Provider interface, Docker CLI runner/provider, policies, RangeManagerService
│   ├── security/          # CSP headers, navigation lockdown, secret redaction
│   └── services/          # Config, logger, SQLite database, secret-free settings
├── public/                # Static local favicon
├── scripts/               # Electron build, dev runner, and icon generator
├── src/
│   ├── app/               # Root App and ErrorBoundary
│   ├── components/        # Layout shell and reusable UI primitives
│   ├── features/          # Command Centre, Lab Manager, Defensive Security, Offensive Security, Network Analysis, Academy, Settings/Audit
│   ├── hooks/             # Desktop IPC state hook (no fake browser fallback)
│   ├── services/          # Honest Electron-vs-browser bridge detection
│   ├── shared/contracts/  # IPC channels, Zod schemas (execution, range, mission, operations, defensive), workspaces
│   ├── styles/            # Tailwind v4 design tokens and base styles
│   └── types/             # Window.kyjiAPI ambient typing
└── tests/
    ├── e2e/               # Playwright _electron smoke spec
    ├── fixtures/          # Temp directory helpers and test-only mock adapters/providers
    ├── integration/       # Services, IPC, RangeManager, Mission Engine, and Defensive integration tests
    ├── security/          # Sender spoofing, payload, CSP, ExecutionBroker, Range, Mission, and Defensive security tests
    └── unit/              # Config, contracts, redaction, logger, SQLite, scope, approval, range, mission, and defensive tests
```

## Prerequisites

- **Node.js** `>=20.19.0 <25.0.0` (tested in development with `v22.24.0`).
- **npm** `10+` (use `npm.cmd` in Windows PowerShell if execution policy blocks `npm`).
- **Windows 10/11 x64** for actual Windows desktop runtime and installer verification.
- On Windows, if prebuilt `better-sqlite3` binaries are unavailable for your Electron ABI, Visual Studio C++ Build Tools and Python 3 are needed for native rebuilds.

Docker, WSL2, Hyper-V, VirtualBox, and AI services are **not** required to start KYJI CYBERLAB normally.

| Capability | Without Docker | With Docker (local images) |
| :--- | :--- | :--- |
| Desktop shell, SQLite, settings, backups, audit | Available | Available |
| `25` `fixture-only` Academy missions, 4 Learning Paths & 12 Courses | Available | Available |
| Defensive Security workstation (overview, fixtures, rules, triage, investigations) | Available | Available |
| Managed single-host & multi-host lab lifecycle, templates & topology verification | Honestly unavailable | Available (approval-gated, `never-pull`) |
| 5 Phase 5 operational tools (`network-discovery`, `service-enumeration`, `http-inspection`, `dns-inspection`, `web-security-check`) | Honestly unavailable | Available if target container includes required CLI (`sh`/`ping`/`nc`/`curl`/`dig`/`nslookup`) |
| Isolated read-only lab diagnostic sessions | Honestly unavailable | Available on running owned isolated containers |
| Live container telemetry collection & approved containment response actions | Honestly unavailable | Available on running owned isolated containers |
| `9` `docker-lab` Academy missions | Honestly unavailable | Available once lab is started & scoped |
| Optional VM providers (Hyper-V / VirtualBox) | Read-only status check (`unavailable` if absent) | Read-only status check (does not block Docker labs) |

## Development Setup

```bash
npm install
npm run icons:generate   # Optional: regenerate build/icon.png and build/icon.ico
```

> **Note on `better-sqlite3` ABI:** `npm install` builds/installs `better-sqlite3` for your host Node.js ABI so `npm test` runs cleanly. Before launching Electron directly on Windows (`npm run dev:electron`), run `npm run rebuild:native` if Electron reports a `NODE_MODULE_VERSION` mismatch. Do not commit native rebuild binaries. `electron-builder` runs `npmRebuild: true` during packaging.

## Available Scripts

| Script | Purpose |
| :--- | :--- |
| `npm run dev` | Starts Vite dev server on port 3000 for **renderer-only browser preview** (desktop IPC is reported unavailable — never mocked). |
| `npm run dev:electron` | Builds main/preload bundles, starts Vite on loopback, and launches Electron desktop app. |
| `npm run build:renderer` | Builds React renderer to `dist/` with strict production CSP meta injection. |
| `npm run build:electron` | Compiles main and sandboxed preload to CommonJS `.cjs` bundles in `dist-electron/`. |
| `npm run build` | Builds renderer, main, and preload. |
| `npm run lint` | Runs strict TypeScript checks on renderer, main, preload, database, and shared contracts. |
| `npm run typecheck` | Runs strict TypeScript checks across renderer, Electron, and test configs. |
| `npm test` | Runs Vitest unit, integration, and security tests. |
| `npm run test:unit` | Runs unit tests only. |
| `npm run test:integration` | Runs integration tests only. |
| `npm run test:security` | Runs security invariant tests only. |
| `npm run test:e2e` | Runs Playwright Electron E2E test (requires Electron binary, matching ABI, and display server). |
| `npm run rebuild:native` | Rebuilds `better-sqlite3` against the installed Electron ABI. |
| `npm run package:win` | Builds production bundles and generates the Windows x64 NSIS installer in `release/`. |
| `npm run package:win:dir` | Produces an unpacked Windows application directory for faster smoke testing. |

## Browser Preview vs. Electron Desktop

When opened in a regular browser (`npm run dev`), the renderer **honestly displays desktop IPC as unavailable**. It does not substitute `localStorage` or mock responses for Electron APIs or SQLite persistence. Browser preview checks visual presentation only and is not proof of Electron or Windows desktop behaviour.

## Specifications & Documentation

- [01 — Product Requirements](docs/01-PRODUCT-REQUIREMENTS.md)
- [02 — Technical Architecture](docs/02-TECHNICAL-ARCHITECTURE.md)
- [03 — Security Architecture](docs/03-SECURITY-ARCHITECTURE.md)
- [04 — Implementation Roadmap](docs/04-IMPLEMENTATION-ROADMAP.md)
- [05 — Repository & Development Strategy](docs/05-REPOSITORY-DEVELOPMENT-STRATEGY.md)
- [ADR 001 — Phase 1 Technical Decisions](docs/adr/001-phase-1-technical-decisions.md)
- [ADR 002 — Phase 2 Execution & Isolation](docs/adr/002-phase-2-execution-isolation.md)
- [ADR 003 — Phase 3 Cyber Range Engine](docs/adr/003-phase-3-cyber-range-engine.md)
- [ADR 004 — Phase 4 Mission & Challenge Engine](docs/adr/004-phase-4-mission-challenge-engine.md)
- [ADR 005 — Phase 5 First Real Operations](docs/adr/005-phase-5-first-real-operations.md)
- [ADR 006 — Phase 5.1 Security Remediation](docs/adr/006-phase-5-1-security-remediation.md)
- [ADR 007 — Phase 6 Defensive Security](docs/adr/007-phase-6-defensive-security.md)
- [ADR 008 — Phase 7 Advanced Environments](docs/adr/008-phase-7-advanced-environments.md)
- [ADR 009 — Phase 8 Digital Forensics](docs/adr/009-phase-8-intelligence-forensics.md)
- [ADR 010 — Phase 8 AI Intelligence Engine](docs/adr/010-phase-8-intelligence-ai.md)
- [ADR 011 — Phase 9 Academy & Content Expansion](docs/adr/011-phase-9-academy-authoring.md)
- [Phase 9 Architecture & Operations Guide](docs/PHASE9-ACADEMY-AUTHORING.md)
