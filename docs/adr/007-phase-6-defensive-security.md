# ADR 007: Phase 6 — Defensive Security, Threat Detection & Incident Response Architecture

## Status
Accepted

## Context
KYJI CYBERLAB Phases 1–5 and Phase 5.1 established the desktop application foundation, Execution Broker default-deny authorization, isolated Docker cyber range lifecycle, declarative mission engine, bounded operational tools, and strict CIDR/Docker network attachment verification.

Phase 6 addresses the defensive domain: transforming the **Defensive Security** workspace from an unavailable placeholder into an authentic, production-grade defensive operations workstation without compromising desktop isolation, introducing autonomous AI remediation, or fabricating synthetic data as live telemetry.

Key architectural challenges addressed:
1. **Host Isolation:** Windows desktop users must never have their host OS event logs or system processes read or monitored.
2. **Defensive Telemetry Ingestion:** How to ingest, normalize, redact, and store telemetry from isolated lab containers, KYJI SQLite operational/audit logs, and controlled training fixtures without conflating real observations with simulated drills.
3. **Detection Engine Safety:** How to provide expressive, multi-source SIEM/EDR detection rules without introducing executable scripts, dynamic regex injection, or dynamic code evaluation (`eval`/`new Function`).
4. **Epistemic Honesty:** Missing telemetry must be reported honestly (`skipped-missing-telemetry`) rather than declaring a system clean. Investigation timelines must strictly distinguish observed facts from inferred correlations and analyst conclusions.
5. **Zero Autonomous Remediation:** Containment actions must never execute autonomously or modify host OS state. Every action requires explicit two-step user approval through the Phase 2 `ExecutionBroker`.

---

## Decisions

### 1. Controlled Telemetry Ingestion & Trust Classifications
- **Source Registry (`electron/defensive/source-registry.service.ts`):** 11 registered defensive telemetry sources. Live container sources (`ssh-auth-events`, `linux-auth-log`, `linux-syslog`, `http-access-log`, `webapp-security-log`, `dns-activity`, `network-connections`, `process-snapshot`, `service-logs`) route exclusively through `ExecutionBroker` -> `PlatformExecutionAdapter` -> `LabProvider.runScopedOperation()` on running, owned containers attached to isolated internal networks (`internal=true`).
- **Host Isolation:** `windows-event-log` is permanently marked `supportedInPhase6: false` (`scopeKind: 'unsupported-os'`) and fails closed with `DEFENSIVE_SOURCE_UNAVAILABLE`. Host event logs are never read.
- **Trust Classifications:** Every `SecurityEvent` carries an immutable `trustClassification`:
  - `'real-lab-telemetry'`: Sourced from live container execution (`executionTruth: 'real'`).
  - `'kyji-tool-observation'`: Sourced from KYJI operational tool runs (`operational_runs`).
  - `'kyji-audit-record'`: Sourced from KYJI security audit events (`security_audit_events`).
  - `'controlled-fixture'`: Sourced from curated, static fixture packs (`executionTruth: 'simulated'`). Fixture events never masquerade as live observations.
- **Secret Redaction & Hashing:** Sensitive tokens (passwords, bearer tokens, API keys) are redacted before hashing and storage. Every event generates a canonical SHA-256 `contentHash` and a deduplication `fingerprint`.

### 2. Bounded Storage & Retention Ceiling
- **Database Schema v7 (`database/migrations/007_defensive_security.ts`):** Additive migration defining 12 defensive tables (`security_events`, `defensive_collection_runs`, `detection_rules`, `detection_runs`, `defensive_alerts`, `defensive_alert_events`, `investigations`, `investigation_alerts`, `investigation_events`, `investigation_findings`, `incident_timeline_entries`, `defensive_response_actions`).
- **Deduplication:** Enforced via `UNIQUE(scope_key, fingerprint)` on `security_events`.
- **Retention Ceiling:** Default 5,000 events. Oldest unpinned, unlinked events are pruned when the ceiling is exceeded. Pinned events (`pinned_for_investigation = 1`) and events linked to investigations are strictly protected from pruning.

### 3. Declarative, Non-Executable Detection Rules
- **Schema Discipline (`src/shared/contracts/defensive.ts`):** Detection rules are strictly structured JSON schemas (`threshold-window`, `sequence`, `field-match`). Zero `eval`, `new Function`, or shell script execution exists in the detection engine.
- **Epistemic Honesty:** If required telemetry sources have not been collected in the target scope, the engine reports `status: 'skipped-missing-telemetry'` rather than `clean`.
- **9 Bundled Rules (`electron/defensive/bundled-rules.ts`):** Covering repeated SSH authentication failures, successful auth following failures, high-risk sudo commands, unexpected listening sockets, suspicious egress connections, abnormal DNS patterns, web attack indicators, repeated HTTP 401/403 denials, and unexpected service state changes.

### 4. Incident Investigations & Epistemic Hierarchy
- **Cross-Lab Link Denial:** Prohibits linking alerts or events from different lab scopes into an investigation (`CROSS_LAB_LINK_DENIED`).
- **Epistemic Classification:** Timeline entries and findings strictly maintain three epistemic tiers:
  - `observed-fact`: Directly captured telemetry lines or audited response completions.
  - `inferred-correlation`: System-detected entity links (shared source IP, related user identity, alert grouping).
  - `analyst-conclusion`: Human analyst hypotheses, assessments, or resolution statements.

### 5. Bounded, Approval-Gated Response & Containment Workflow
- **Zero Autonomous Remediation:** Containment actions require a two-step workflow:
  1. `requestResponseAction`: Validates lab scope, creates a pending action record (`awaiting-approval`), and requests a single-use approval ticket from `ExecutionBroker`.
  2. `confirmResponseAction`: Validates the single-use approval token, presents human approval decision (`allow`/`deny`), and executes only upon authorized confirmation.
- **Single-Use Approval Security:** Raw approval tokens reside strictly in main-process memory (`pendingTokens`) and are never exposed over IPC or written to SQLite.
- **Fail-Closed Primitives:**
  - `isolate-lab-target` (runtime network disconnect) is honestly marked `unavailable` (`RESPONSE_ACTION_UNAVAILABLE`) because Docker does not expose a verified live disconnect primitive for provisioned bridge networks.
  - `stop-lab-target` cleanly stops the owned container, updates identity lifecycle to `stopped`, and notifies lab session listeners.
  - `inspect-target-state`, `recheck-service`, and `collect-targeted-logs` perform bounded read-only container verifications.
  - `record-containment-decision` logs an audited human containment decision without mutating runtime container state.

---

## Consequences

### Positive
- Full end-to-end defensive capability: 11 telemetry sources, 3 fixture packs, 9 detection rules, alert triage, incident investigations with entity correlation, chronological timelines, and audited containment.
- Strong security guarantees: Host OS event logs are never read; container operations execute exclusively through `ExecutionBroker` within verified isolated Docker networks.
- Clean epistemic clarity: Users and students clearly see what is an observed fact versus a system inference or analyst conclusion.
- Zero AI hallucination or autonomous remediation risk.

### Negative / Trade-offs
- Windows Event Log ingestion remains unavailable for host inspection; future Windows VM providers (Hyper-V / VirtualBox in Phase 7) will be required for Windows event log testing.
- Runtime network disconnection (`isolate-lab-target`) requires stopping the target container rather than dynamic bridge detachment.
- Local SQLite database is not tamper-proof against a host OS administrator with direct file access (documented limitation).
