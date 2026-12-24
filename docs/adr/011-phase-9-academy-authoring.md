# ADR 011 — Phase 9 Academy Learning System, Mission Expansion, Connected Campaigns & Authoring Studio

- **Status:** Accepted
- **Phase:** Phase 9
- **Date:** 2026-12-24

## Context

Following completion of Phases 1–8 (desktop foundation, ExecutionBroker isolation, Cyber Range Engine, Mission Engine, Phase 5/5.1 operational tools, Defensive Security workstation, Multi-host Advanced Environments, Digital Forensics, and the Gemini/Ollama AI Intelligence Engine), Phase 9 expands KYJI CYBERLAB's educational curriculum, scenario depth, adversary–defender campaign continuity, and safe content authoring workflows without altering Phase 10's release/hardening scope or weakening any Phase 2–8 security boundaries.

## Architectural Decisions

1. **Deterministic SQLite Academy Curriculum & Progression (`electron/academy/`)**
   - Stores canonical curriculum metadata and user progress inside additive SQLite migration `011_phase9_academy_authoring` (`academy_paths`, `academy_courses`, `academy_lesson_progress`, `academy_assessment_attempts`, `academy_achievements`).
   - Defines **4 Learning Paths** and **12 Courses** covering Foundations, Adversary & Purple-Team Operations, Defensive Engineering & Forensics, and Enterprise Security Architecture.
   - Multi-block lessons (`explanation`, `diagram`, `command-example`, `terminal-output`, `reference-table`, `glossary-terms`) record `viewed_at` timestamps only; viewing a lesson grants **zero** completion credit (`lesson-view` never sets `completed_at`). Progression requires passing deterministic Knowledge Checks (`knowledge_check_passed`), completing linked practical requirements (`linked-mission-completion` or `structured-verification`), and passing graded Course Assessments in the main process (`academy.service.ts`).
   - Course prerequisites (`prerequisiteCourseIds`) gate higher-tier courses deterministically and evaluate persistent achievements from real SQLite progress and mission history.

2. **Expanded Mission Catalogue (34 Missions) & Connected Adversary–Defender Campaigns**
   - Expands `STARTER_MISSIONS` (`electron/mission/starter-missions.ts` + `phase9-missions.ts`) from 20 to **34** strictly data-only missions (**25** `fixture-only`, **9** `docker-lab`) across all **17** approved categories, **4** difficulty tiers (`introductory`, `intermediate`, `advanced`, `expert`), and **4** operational perspectives (`adversary`, `defender`, `purple`, `architect`).
   - Introduces **4 Connected Adversary–Defender Campaigns** persisted via `campaign_progress_links`. When executed in managed Docker environments, campaign progression links directly to persisted lab/event/forensic records; when run standalone offline, missions explicitly run against documented controlled datasets (`fixture-only`) without fabricating telemetry.
   - Explicitly documents that Windows / Active Directory domain controller labs require Hyper-V or VirtualBox virtual machines rather than fake Docker-based AD emulation.

3. **Enterprise Topology & Forensic Deterministic Objective Validators (`electron/mission/validator.ts`)**
   - Adds `trusted-environment-topology-check` (reading Phase 7 `environments`, `environment_networks`, `targets`) and `trusted-forensic-case-check` (reading Phase 8 `forensic_cases`, `forensic_evidence`, `forensic_ioc_matches`, `forensic_findings`, `forensic_reports`) so missions validate genuine stored Phase 7–8 database state deterministically without host shortcuts.

4. **Mission Authoring, Review Workflow & Immutable Versioning (`electron/mission/authoring.service.ts`)**
   - Stores drafts, immutable snapshots, and audit events in `authored_mission_drafts`, `authored_mission_versions`, and `authored_mission_review_events`.
   - Enforces full validation (Zod schema checks, DFS cycle detection, executable/shell/script rejection, `:latest`/host-network/internet/public-CIDR prohibitions, scoring consistency) returning structured field-path diagnostics (`AuthoringValidationDiagnostic[]`).
   - Enforces the strict lifecycle state machine `draft` -> `ready-for-review` -> `approved` -> `published` -> `archived`, protecting `authored_mission_versions` with SQLite `BEFORE UPDATE` and `BEFORE DELETE` immutability triggers (`trg_authored_mission_versions_immutable_*`).
   - `MissionCatalogueService` dynamically reloads published authored versions alongside starter missions while validating every item identically.

5. **AI-Assisted Scenario Draft Boundary (`IntelligenceManagerService.generateScenarioDraft`)**
   - Reuses Phase 8's main-process `GeminiProvider` and `OllamaProvider` with prompt fencing, secret redaction, and strict Zod output parsing to propose candidate scenario JSON.
   - AI-generated candidates are stored strictly in `draft` status with `reviewStatus: 'ai-generated-unreviewed'`, and can never self-approve or self-publish.

6. **IPC Surface & Workspaces (`IPC_API_VERSION = '1.9.0'`)**
   - Adds 19 narrow Zod-validated `kyji:v1:academy:*`, `kyji:v1:missions:list-campaigns`, `kyji:v1:authoring:*`, and `kyji:v1:ai:generate-scenario-draft` IPC channels (**140 total channels**).
   - Replaces the standalone `MissionsView` slot in `App.tsx` with the 4-tab `AcademyWorkspace` (`Paths & Overview`, `Courses & Lessons`, `Missions & Campaigns`, `Authoring Studio`) and adds a persisted **Academy Learning & Mission Achievements** dossier section to `ReportsView.tsx`.

## Verification & Known Limits

- **Verified in headless Linux environment:** TypeScript (`typecheck`, `lint`), Vitest unit/integration/security test suites, Vite renderer + esbuild main/preload production builds, and Playwright E2E spec registration.
- **Not runtime-verified in this environment:** Live Windows 10/11 Electron desktop execution, live Docker Engine lab provisioning, Hyper-V / VirtualBox virtual machines, and live external Gemini or Ollama API endpoints.
