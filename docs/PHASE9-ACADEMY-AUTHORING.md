# Phase 9 — Academy, Content Expansion & Mission Authoring

## Overview

Phase 9 builds the **Academy & Content Expansion** layer on top of Phases 1–8 using schema migration `011_phase9_academy_authoring` (SQLite **v11**) and `IPC_API_VERSION = '1.9.0'` (**140** Zod-validated IPC channels).

## Core Subsystems

### 1. Academy Curriculum & Progression (`electron/academy/`)
- **Curriculum (`curriculum.ts`):** 4 Learning Paths and 12 Courses composed of modules, structured content blocks (`explanation`, `diagram`, `command-example`, `terminal-output`, `reference-table`, `glossary-terms`), inline Knowledge Checks, Practical Requirements, and 3-question Course Assessments.
- **Deterministic Progression (`academy.service.ts`):**
  - Opening or viewing a lesson (`academyMarkLessonViewed`) records `viewed_at` only and never grants completion credit.
  - Lessons complete only after Knowledge Check verification (`academySubmitKnowledgeCheck`) and any required Practical Requirement (`linked-mission-completion` against real `mission_instances`, or `structured-verification`).
  - Courses require prerequisite completion and passing the graded Course Assessment (`academySubmitCourseAssessment`).
  - Achievements (`academy_achievements`) are unlocked deterministically from verified course completions, campaign milestones, and total missions solved.

### 2. Expanded Mission Catalogue & Connected Campaigns (`electron/mission/`)
- **34 Starter Missions:** `25` `fixture-only` + `9` `docker-lab` across all `17` categories, `4` difficulties (`introductory`, `intermediate`, `advanced`, `expert`), and `4` perspectives (`adversary`, `defender`, `purple`, `architect`).
- **4 Connected Campaigns:** Multi-stage adversary -> defender/forensic scenarios tracked via `campaign_progress_links`. Managed Docker runs tie campaign progression to persisted Phase 3–8 lab/event/forensic records; standalone offline runs explicitly use controlled mission datasets.
- **Enterprise & Windows/AD Honesty:** `trusted-environment-topology-check` validates Phase 7 multi-host SQLite topologies (`environments`, `environment_networks`, `targets`), and `trusted-forensic-case-check` validates Phase 8 forensic artefacts (`forensic_cases`, `forensic_evidence`, `forensic_ioc_matches`, `forensic_findings`, `forensic_reports`). Windows / Active Directory domain controller labs explicitly state Hyper-V or VirtualBox VM requirements instead of fake Docker AD emulation.

### 3. Mission Authoring Studio & AI Scenario Generation
- **Lifecycle (`authoring.service.ts`):** `draft` -> `ready-for-review` -> `approved` -> `published` -> `archived`.
- **Safety & Validation:** All drafts undergo schema, cycle, scoring, and dangerous-pattern checks (no `<script>`, shell commands, `:latest` tags, `hostNetwork`, `allowInternet`, or public CIDRs) with field-path diagnostics (`AuthoringValidationDiagnostic[]`).
- **Immutability:** Published mission snapshots in `authored_mission_versions` are protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers and reloaded dynamically by `MissionCatalogueService`.
- **AI Candidate Drafts:** `IntelligenceManagerService.generateScenarioDraft` uses Phase 8's configured Gemini or Ollama provider to generate candidate scenario JSON stored strictly as `draft` + `ai-generated-unreviewed`. Auto-approval and auto-publishing are permanently prohibited.

### 4. Renderer Workspaces
- **`AcademyWorkspace` (`src/features/academy/AcademyWorkspace.tsx`):** 4 tabs (`Paths & Overview`, `Courses & Lessons`, `Missions & Campaigns`, `Authoring Studio`).
- **`MissionsView` (`src/features/missions/MissionsView.tsx`):** Updated with `expert` difficulty and `perspective` filters, Phase 9 intelligence/organisation/campaign briefing metadata, and submission controls for `forensic-case-check`, `environment-topology-check`, and `topology-inspection`.
- **`ReportsView` (`src/features/reports/ReportsView.tsx`):** Includes a persisted **Academy Learning & Mission Achievements** dossier backed by `academyGetProgressReport`.
