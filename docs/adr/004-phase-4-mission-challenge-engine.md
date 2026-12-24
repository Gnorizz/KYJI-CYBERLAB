# ADR 004 — Phase 4: Mission & Challenge Engine

- **Status:** Accepted (Phase 4 implemented)
- **Date:** 2026-12-22
- **Phase:** Phase 4 — Mission & Challenge Engine

## Context

Phases 1–3 established the hardened Electron desktop foundation, SQLite persistence with sequential migrations, the default-deny `ExecutionBroker`, single-use approvals, the Docker-backed `RangeManagerService`, isolated internal networking, and ownership-verified reconciliation.

Phase 4 introduces the structured Mission & Challenge Engine so KYJI CYBERLAB can run validated, repeatable, provider-independent cybersecurity missions without prematurely adding offensive tool suites, general-purpose terminals, SIEM/defensive monitoring, forensic acquisition, AI execution, or VM providers.

## Architectural Decisions

1. **Strictly data-only mission definitions (`@shared/contracts/mission` + `electron/mission/definition-validator.ts`).**
   - Missions contain zero executable JavaScript, shell commands, or arbitrary evaluation hooks.
   - Startup validation verifies strict Zod schemas, prohibits script/shell patterns, detects objective dependency cycles via DFS, verifies option references, enforces `sum(objective.points) + evidenceQualityBonus === maxScore`, validates any `requiredLab` against Phase 3 network/image policy rules, and checks a canonical SHA-256 `contentSha256` hash.

2. **Two explicit environment modes with honest labelling.**
   - `fixture-only` (5 starter missions): Uses bounded, explicitly labelled controlled training data and runs immediately even when Docker is unavailable. Never pretends to be live daemon or target telemetry.
   - `docker-lab` (1 starter mission): Integrates exclusively with Phase 3 `RangeManagerService` to prepare a compliant draft lab or attach an existing non-destroyed lab. Never auto-pulls images, never auto-provisions containers, and never executes host commands when Docker is absent.

3. **Deterministic main-process validation, scoring, and evidence provenance.**
   - Renderer submissions are bounded typed interaction payloads (`single-choice`, `multi-choice`, `structured-fields`, `text-answer`, `lab-state-check`, `config-inspection`, `topology-inspection`, `target-metadata-inspection`).
   - All `sourceTrustClass` tags, validation verdicts, objective state transitions, unlocks, and `ScoreBreakdown` values are computed exclusively in the Electron main process. Renderer-supplied `score`, `completed`, `trustClass`, or `owner`/`actor` fields are rejected by strict Zod schemas.
   - Evidence items are canonicalised, redacted, capped at 16 KB (`MAX_EVIDENCE_PAYLOAD_BYTES`), and stored with a SHA-256 `content_hash` in SQLite. **Honest limitation:** local SQLite storage is append-oriented for audit events and hash-recorded for evidence, but is not cryptographically tamper-proof against a local host administrator with filesystem access.

4. **Additive SQLite migration `004_mission_engine`.**
   - Preserves all Phase 1–3 tables and rows with automatic pre-migration backups on upgrade.
   - Adds `mission_catalog_versions`, `mission_instances`, `mission_objective_progress`, `mission_interactions`, `mission_hint_usage`, `mission_evidence`, and `mission_validations`.
   - Mission attempts are independent rows; resetting a mission never deletes or overwrites completed history.

5. **Execution boundary and ownership preservation.**
   - The Mission Engine introduces zero direct Docker CLI pathways and never bypasses `ExecutionBroker`.
   - `resetMission` verifies ownership on every tracked managed resource linked to the lab and refuses cleanup if any resource lacks verified KYJI ownership labels.
   - Non-blocking `reconcileOnStartup()` marks interrupted attempts (`preparing`, `provisioning`, `validating`, `resetting`) or attempts whose linked lab is missing/destroyed/errored as `recovery-required`.

6. **Narrow versioned IPC (`1.3.0`) & Missions workspace.**
   - Added 12 validated mission channels (35 total IPC channels, 37 `window.kyjiAPI` keys).
   - Enabled the existing `academy` workspace (`Missions & Academy`) with Catalogue, Briefing, Active Mission, History & Results, and Recovery tabs using the single-elevation dark-slate UI primitives.

## Consequences

- **Positive:** Users can immediately learn and verify mission mechanics with 5 fixture-only missions while preserving strict fail-closed Docker integration for live-lab missions.
- **Negative / Deferred:** Full Phase 5 security tool execution, Phase 6 defensive telemetry, Phase 7 optional VM providers, Phase 8 AI assistant, and expanded Phase 9 Academy courses remain deferred. Live `docker-lab` execution requires Windows/Docker verification at the planned post-Phase-5 desktop checkpoint.
