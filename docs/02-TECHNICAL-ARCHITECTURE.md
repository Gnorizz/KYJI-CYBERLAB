# KYJI CYBERLAB

## Technical Architecture Specification

**Version:** 1.0\
**Status:** Approved baseline

------------------------------------------------------------------------

## 1. Architecture objectives

The architecture must support real, controlled cybersecurity execution
while remaining modular, testable, secure and practical on modest
Windows hardware.

Primary objectives: - Separate the user interface from privileged
execution. - Centralise policy, scope and permission enforcement. -
Abstract lab providers and security tools behind stable interfaces. -
Make simulation and real execution distinguishable. - Support
deterministic mission validation and evidence capture. - Allow future
providers and online capabilities without a rewrite.

## 2. Proposed technology baseline

  -----------------------------------------------------------------------
  Area                                Baseline
  ----------------------------------- -----------------------------------
  Desktop shell                       Electron

  UI                                  React, TypeScript

  Build tooling                       Vite

  Styling                             Tailwind CSS with a documented
                                      design system

  Runtime services                    Node.js within Electron main
                                      process and dedicated workers where
                                      appropriate

  Validation                          Zod or equivalent runtime schema
                                      validation

  Local persistence                   SQLite

  Container labs                      Docker Engine / Docker Desktop
                                      adapter

  VM labs                             Optional Hyper-V and VirtualBox
                                      adapters in a later phase

  Unit/integration tests              Vitest

  UI and end-to-end tests             Playwright plus Electron-compatible
                                      test harness

  Packaging                           electron-builder

  Version control                     Git and private GitHub repository
  -----------------------------------------------------------------------

Versions must be selected and pinned during implementation after
compatibility review. Do not blindly upgrade major dependencies.

## 3. High-level system model

The application is divided into a **control plane** and an **execution
plane**.

### 3.1 Control plane

Responsible for: - UI state and navigation. - User settings and local
database. - Mission catalogue and mission state. - Lab definitions and
lifecycle requests. - Policy decisions and approval workflows. - Tool
and provider registries. - Audit events and evidence metadata. - AI
request orchestration.

### 3.2 Execution plane

Responsible for: - Starting and supervising lab resources. - Running
approved commands inside the selected environment. - Enforcing scope and
resource limits. - Collecting output and supported telemetry. -
Cancelling, timing out and cleaning up operations.

The renderer must never receive unrestricted Node.js or operating-system
access.

## 4. Electron process boundaries

### Renderer

-   React UI only.
-   No Node integration.
-   Context isolation enabled.
-   Sandboxing enabled where compatible.
-   Communicates through a narrow, typed preload API.
-   Must not make privileged system calls directly.

### Preload

-   Exposes only explicitly approved API methods.
-   Validates argument shapes before IPC where practical.
-   Does not expose generic `send`, `invoke`, filesystem or shell
    access.
-   Keeps the public API small and versioned.

### Main process

-   Owns application lifecycle, windows, trusted IPC registration and
    service orchestration.
-   Performs sender validation on every privileged IPC handler.
-   Delegates execution to dedicated services or workers.
-   Does not trust renderer-supplied target identifiers or permissions
    without server-side validation.

### Workers and execution broker

-   Perform long-running operations outside UI event handlers.
-   Enforce timeouts, cancellation and resource ceilings.
-   Return structured results and lifecycle events.
-   Must be supervised so crashes do not leave orphaned lab processes.

## 5. Core engines

### 5.1 Range Engine

Provides lab-provider abstraction and lifecycle: - Create, inspect,
start, stop, reset and destroy. - Track resources and provider state. -
Manage lab topology and target identity. - Reconcile expected state with
actual provider state.

### 5.2 Operations Engine

Provides the security-tool registry and operation orchestration: - Tool
metadata, version and availability. - Supported target types and
required permissions. - Input validation and command construction. -
Execution request and result lifecycle. - Output normalisation.

### 5.3 Execution Engine

Provides the broker, policy checks and process supervision: - User
approval state. - Scope and target validation. - Execution
permissions. - Timeouts and resource limits. - Cancellation and
cleanup. - Auditable execution records.

### 5.4 Security Engine

Provides: - Trust-boundary enforcement. - Scope policy. - Permission
decisions. - Secret handling. - Isolation checks. - Security event
logging and fail-closed decisions.

### 5.5 Intelligence Engine

Provides: - AI provider abstraction. - Context assembly and redaction. -
Prompt and response policy. - Model capability metadata. - User-approved
action proposals. - Local and cloud provider support.

### 5.6 Evidence Engine

Provides: - Evidence objects and provenance. - Hashing and integrity
checks. - Chain-of-custody events. - Mission validation inputs. - Report
generation and export.

## 6. Provider abstraction

Use interfaces so the application is not coupled to a single lab
technology.

### Lab provider interface

Conceptual operations: - `capabilities()` -
`validateDefinition(definition)` - `createLab(definition)` -
`getLabStatus(labId)` - `startLab(labId)` - `stopLab(labId)` -
`resetLab(labId)` - `destroyLab(labId)` - `listResources(labId)`

Initial implementation: Docker adapter where Docker is installed and
available. A deterministic simulation provider may be used for teaching
or UI development, but must be explicitly labelled and must never
masquerade as Docker or real execution.

Future implementations may include Hyper-V, VirtualBox and remote
providers.

### AI provider interface

Conceptual operations: - `getCapabilities()` -
`validateConfiguration()` - `generateResponse(context)` -
`cancel(requestId)` where supported

Provider implementations must not receive secrets or unrestricted host
data by default.

### Tool adapter interface

Each tool adapter should define: - Stable tool identifier and display
name. - Supported version range. - Availability and installation
state. - Supported target types. - Required permissions and scope. -
Input schema. - Safe command construction. - Timeout and resource
profile. - Output parser and provenance metadata.

## 7. Mission data model

Mission definitions should be versioned and validated at load time.

A mission should include: - Unique ID and schema version. - Title,
description, difficulty and learning objectives. - Scenario background
and fictional organisation metadata. - Required provider capabilities. -
Lab definition and target inventory. - Explicit allowed scope. - Tasks
and dependencies. - Hints and guidance. - Evidence requirements. -
Validation rules. - Scoring/completion rules. - Reset strategy. -
Content author and revision metadata.

Mission content must be treated as data, not executable application
code. Do not load arbitrary scripts from untrusted mission packages.

## 8. Execution request lifecycle

1.  User selects a lab and operation.
2.  UI displays target, scope, command or action summary and expected
    effect.
3.  Main process resolves the lab and target from trusted local state.
4.  Security Engine validates scope and required permissions.
5.  User approval is checked for operations requiring it.
6.  Execution broker creates an auditable job.
7.  Provider executes within the selected environment.
8.  Broker streams structured progress and captures output.
9.  Timeout, cancellation or completion is handled.
10. Result and evidence metadata are persisted.
11. UI displays the truthful result state.

Any failed policy check must prevent execution. The application must not
fall back to host execution.

## 9. Local data architecture

Use SQLite for structured local state. Suggested domains: - Application
settings. - Provider and dependency inventory. - Lab definitions and
instances. - Mission catalogue and progress. - Execution jobs and
results. - Approval records. - Audit events. - Evidence metadata and
hashes. - AI provider configuration metadata. - Report metadata.

Store large evidence artifacts separately from the database, using
controlled application data directories. Store references, size, hash,
provenance and timestamps in SQLite.

Use database migrations. Migrations must be versioned, tested,
reversible where practical, and backed up before destructive schema
changes.

## 10. Security and audit events

Every privileged operation should produce structured audit events
with: - Event ID and timestamp. - User action or initiating component. -
Lab and target identifiers. - Requested operation. - Scope decision and
approval reference. - Provider and execution job identifiers. - Outcome,
exit status and error classification. - Evidence references where
applicable.

Never record passwords, API keys, private keys or raw authentication
tokens in ordinary logs.

## 11. AI architecture

AI is advisory and must be separated from execution authority.

Suggested flow: 1. Build a minimal context from the active mission,
selected lab and user-provided question. 2. Redact secrets and unrelated
personal or host information. 3. Ask the configured provider for an
explanation or proposed action. 4. Parse structured action proposals
into a constrained schema. 5. Display command, target, scope and risk to
the user. 6. Require approval and run the normal policy pipeline before
execution.

AI-generated text is untrusted input. It must never modify policy, grant
permissions or bypass validation.

## 12. Dependency management

The integrated dependency manager should: - Detect installed tools and
supported versions. - Explain why a dependency is required. - Show
download size and source before installation. - Verify source and
integrity where supported. - Avoid repeated downloads when a valid
cached package exists. - Support user cancellation. - Distinguish
required, optional and unavailable dependencies. - Never silently
download or execute an unverified binary.

Do not bundle all third-party tools into the main installer.

## 13. Repository layout proposal

``` text
KYJI-CYBERLAB/
├── docs/
├── electron/
│   ├── main/
│   ├── preload/
│   ├── ipc/
│   ├── security/
│   ├── services/
│   └── workers/
├── src/
│   ├── app/
│   ├── components/
│   ├── features/
│   ├── hooks/
│   ├── services/
│   ├── styles/
│   └── types/
├── database/
│   ├── migrations/
│   └── schema/
├── missions/
│   ├── schemas/
│   └── catalogue/
├── providers/
│   ├── labs/
│   ├── ai/
│   └── tools/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── security/
│   └── e2e/
├── scripts/
├── public/
├── package.json
└── README.md
```

The exact structure may evolve, but responsibilities and trust
boundaries must remain clear.

## 14. Testing strategy

-   Unit tests for schemas, policy decisions, parsers and state
    transitions.
-   Integration tests for database, IPC, providers and broker.
-   Security tests for sender validation, scope bypass, privilege
    escalation and injection.
-   Provider contract tests shared by every lab adapter.
-   End-to-end tests for critical user journeys.
-   Windows runtime tests for installation, execution, cleanup and
    recovery.

Static analysis, automated tests, AI Studio checks and actual Windows
runtime verification are different evidence categories. Reports must
identify which checks were actually performed.

## 15. Performance and reliability

-   Keep idle CPU and memory usage low.
-   Use bounded queues and output buffers.
-   Avoid blocking the renderer or main event loop.
-   Support cancellation and bounded timeouts.
-   Reconcile lab state after app restart.
-   Detect and report orphaned resources.
-   Avoid collecting host telemetry unless required, disclosed and
    explicitly enabled.

## 16. Future online architecture

Future online services may provide accounts, authentication, mission
catalogue distribution, progress sync, cloud AI and optional remote
labs.

The desktop app must remain useful without these services. Online
services must not weaken local scope enforcement or silently gain
control of local execution.
