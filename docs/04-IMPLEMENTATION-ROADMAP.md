# KYJI CYBERLAB

## Phased Implementation Master Plan

**Version:** 1.0\
**Status:** Approved baseline

------------------------------------------------------------------------

## 1. Delivery strategy

Build a dependable desktop cyber-range foundation before expanding into
a large catalogue of tools, environments and online services.

Work proceeds through ten phases. Each phase has explicit entry
conditions, deliverables, verification and exit criteria. A phase is not
complete merely because code has been generated or a UI screen exists.

## 2. Ten-phase roadmap

### Phase 1 --- Desktop Foundation

**Purpose:** Establish the secure, maintainable desktop application.

Deliverables: - Electron, React and TypeScript foundation. - Vite build
and development workflow. - Secure preload and typed IPC contract. -
Window lifecycle and sender validation. - Local SQLite database and
migration framework. - Application configuration and structured
logging. - Navigation shell and design system. - Unit, integration and
basic end-to-end test setup. - Reproducible Windows build and packaging
baseline.

Exit criteria: - App launches reliably in development and packaged
form. - Renderer has no unrestricted Node access. - Privileged IPC
handlers validate sender and payload. - Database migrations and backup
behaviour are tested. - Build, typecheck and tests pass. - No
placeholder capability is presented as working functionality.

### Phase 2 --- Execution & Isolation Foundation

**Purpose:** Build the central policy and execution boundary before
adding powerful tools.

Deliverables: - Execution broker and job lifecycle. - Permission model
and explicit user approval. - Lab and target identity model. - Scope
allowlists and default-deny enforcement. - Timeout, cancellation and
resource-limit framework. - Process supervision and cleanup. -
Structured audit events. - Security test harness.

Exit criteria: - Every consequential operation passes through policy
enforcement. - Out-of-scope requests are rejected. - Approval cannot be
reused for a different target or operation. - Cancellation and cleanup
are verified. - Unknown safety state fails closed.

### Phase 3 --- Cyber Range Engine

**Purpose:** Manage repeatable lab environments.

Deliverables: - Lab-provider interface. - Initial Docker provider
adapter, subject to local availability. - Lab
create/start/stop/status/reset/destroy lifecycle. - Dedicated lab
networking and target inventory. - Resource inspection and limits. -
Provider health checks and state reconciliation. - Clear
simulation-provider labelling if a simulation adapter is included.

Exit criteria: - A lab can be created, started, inspected, stopped and
reset. - Provider failures are handled safely. - Lab resources are
isolated and cleaned up. - Restart reconciliation detects inconsistent
or orphaned resources.

### Phase 4 --- Mission & Challenge Engine

**Purpose:** Make structured challenges reliable and verifiable.

Deliverables: - Versioned mission schema. - Mission catalogue and
loader. - Task dependencies and objective state. - Hints and learning
guidance. - Evidence requirements. - Deterministic validation rules. -
Scoring and completion state. - Reset and recovery definitions.

Exit criteria: - Invalid mission packages are rejected. - Mission
completion depends on validation evidence. - Progress survives
restart. - Reset returns the environment to the defined baseline. -
Simulated evidence is never mislabelled as real.

### Phase 5 --- First Real Operations

**Purpose:** Introduce real tools in tightly controlled labs.

Deliverables: - Lab terminal and output streaming. - Tool registry and
adapters. - Integrated dependency manager. - Initial network discovery
and enumeration workflow. - Initial web application testing workflow. -
Exercises against deliberately vulnerable lab targets. - Command review,
approval and execution history.

Exit criteria: - Commands run only in the selected authorised lab. -
Target and scope are visible before execution. - Tool output and exit
status are captured. - Missing tools are reported honestly. - No
host-execution fallback exists. - Operations are covered by security and
integration tests.

### Phase 6 --- Defensive Security

**Purpose:** Provide genuine defensive investigation workflows.

Deliverables: - Supported log and event ingestion. - Normalised event
model. - Detection rules and alert lifecycle. - Investigation
workspace. - Timeline and evidence links. - Incident notes and response
actions. - Remediation verification.

Exit criteria: - Events retain source and provenance. - Detection
results are reproducible. - Simulated events are clearly labelled. -
Investigation findings link to evidence. - Response actions remain
within the approved lab scope.

### Phase 7 --- Advanced Environments

**Purpose:** Expand target realism and environment diversity.

Deliverables: - **Core multi-host networking (Docker-based):** Multi-host
enterprise-style Linux networks, advanced network topology, and
supporting service dependencies built on the Docker provider. -
**Optional VM provider expansions:** Hyper-V and/or VirtualBox
integration after compatibility testing, Windows VM target images, and
VM snapshot/restore workflows.

Initial-release note: Hyper-V, VirtualBox, and Windows VM target
providers are optional provider expansions that do not automatically
block the initial release when the required Docker-based capabilities
(including supported multi-host Linux scenarios) are complete and
verified.

Exit criteria: - Multi-host Docker network isolation and service
dependencies are verified. - Where optional VM providers are enabled, VM
lifecycle, cleanup, network isolation, and snapshot restoration are
reliable. - Resource requirements are disclosed. - Provider-specific
failures do not compromise the host.

### Phase 8 --- Intelligence & Forensics

**Purpose:** Improve analysis, evidence handling and reporting.

Deliverables: - Packet analysis integrations. - Forensic acquisition and
examination workflows. - Hashing and evidence integrity verification. -
Chain-of-custody records. - Cloud AI provider integration. - Optional
local AI provider integration. - Evidence-grounded report generation.

Exit criteria: - Evidence provenance is retained. - AI claims are
distinguishable from observed facts. - Secrets are redacted from
provider context. - Reports identify source evidence and uncertainty. -
AI cannot bypass normal execution controls.

### Phase 9 --- Academy & Content Expansion

**Purpose:** Expand the learning experience and mission catalogue.

Deliverables: - Beginner-to-expert learning paths. - Course and lesson
progression. - Additional free labs and missions. - Content authoring
and validation workflow. - Scenario generation assistance with human
review. - Mission catalogue quality and compatibility checks.

Exit criteria: - Mission content follows the versioned schema. - Every
published mission has tested setup, objectives, validation and reset. -
Difficulty and prerequisites are documented. - Generated content is
reviewed before publication. - Catalogue growth does not reduce
reliability.

### Phase 10 --- Hardening & Release

**Purpose:** Prepare a dependable public or private release.

Deliverables: - Full security and dependency audit. - Isolation and
scope regression suite. - Windows runtime compatibility testing. -
Performance and resource testing. - Installer, uninstaller and update
workflow. - Crash recovery and data migration verification. - Release
documentation and support guidance.

Exit criteria: - All release gates pass or have formally accepted
exceptions. - Packaged app is tested on supported Windows systems. -
Updates preserve user data and recover from interruption. - No critical
security issue remains open. - Release notes accurately describe
supported capabilities and limitations.

## 3. First-release definition

The first release should prioritise a small, high-quality set of
complete workflows over a large number of unfinished features.

Target approximately 10--15 thoroughly tested missions, supported by: -
Reliable lab management. - Real isolated execution. - Working terminal
and tool adapters. - Offensive exercises against deliberately vulnerable
targets. - Basic defensive event investigation. - Mission validation and
evidence. - AI assistance with explicit approval. - Reset, cleanup and
recovery. - Useful reports.

## 4. Future online expansion

After the desktop product is stable, evaluate: - User accounts and
authentication. - Cloud mission catalogue. - Learning-progress
synchronisation. - Cloud AI services. - Optional remote lab
provisioning. - Web companion for profile, progress, history and
reports. - Multiplayer and collaborative missions.

Online features must not weaken desktop security or make local labs
dependent on a cloud service without a deliberate product decision.

## 5. Quality gates

Every phase must pass: 1. Requirements review. 2. Architecture and
trust-boundary review. 3. Typecheck and lint where configured. 4. Unit
tests. 5. Relevant integration tests. 6. Security tests for affected
boundaries. 7. Build verification. 8. Runtime verification appropriate
to the phase. 9. Documentation and known-limitations update. 10. Git
review and recoverable commit.

## 6. Verification language

Development reports must distinguish: - **Static verification:** source
inspection, typecheck, lint and static analysis. - **Automated
verification:** tests executed by the test framework. - **Provider
verification:** actual provider or tool integration tested. - **Windows
runtime verification:** application and feature tested on Windows. -
**Manual verification:** user-visible behaviour checked by a person.

Never describe static checks as proof of runtime behaviour. Record what
was run, where, and with what result.

## 7. Hardware-aware development

The initial development machine is a modest Windows laptop. Therefore: -
Avoid unnecessary simultaneous Docker, VM and AI workloads. - Defer
heavyweight VM scenarios until the adapter and resource model are
ready. - Keep AI providers optional. - Show estimated resource
requirements before lab launch. - Avoid repeated large downloads through
caching and version pinning. - Prefer incremental builds and targeted
tests during development.

## 8. Change control

New features may be added during a phase, but they must not silently
expand scope or weaken existing controls. Record changes in the relevant
specification, update acceptance criteria, and review their impact on
security, dependencies, performance and release timing.

A phase may be split into smaller stages. Each stage must have a clear
goal and a verification checkpoint.
