# KYJI CYBERLAB

## Repository & Development Environment Strategy

**Version:** 1.0\
**Status:** Approved baseline

------------------------------------------------------------------------

## 1. Purpose

This document defines how the KYJI CYBERLAB repository is organised, how
development changes are introduced, and how the Windows and AI-assisted
development environments are verified.

The goal is to keep the repository authoritative, prevent accidental
loss or divergence, and make every implementation stage reviewable and
reproducible.

## 2. Repository identity

-   **GitHub repository:** `Gnorizz/KYJI-CYBERLAB`
-   **Repository URL:** `https://github.com/Gnorizz/KYJI-CYBERLAB`
-   **Initial visibility:** Private
-   **Primary branch:** `main`
-   **Local working directory:**
    `C:\\Users\\personal\\Desktop\\KYJI-CYBERLAB`

The GitHub repository is the shared source of truth. The local Windows
working copy is used for actual builds and runtime testing. AI Studio is
an assisted editing environment, not an independent source of truth.

## 3. Branching and change management

-   Keep `main` in a buildable, reviewable state.
-   Use a dedicated feature or phase branch for substantial work when
    the workflow supports it.
-   Do not overwrite or replace `main` merely to make an AI Studio
    import work.
-   Before a substantial change, record the current branch and commit.
-   Review diffs before committing.
-   Commit coherent, tested units of work.
-   Push only after local review and appropriate verification.
-   Never force-push or rewrite shared history as a routine fix.

Suggested branch names: - `phase-1-foundation` -
`phase-2-execution-isolation` - `feature/lab-manager` -
`fix/ipc-sender-validation`

## 4. Repository documentation

Keep authoritative project documents in `docs/`: -
`01-PRODUCT-REQUIREMENTS.md` - `02-TECHNICAL-ARCHITECTURE.md` -
`03-SECURITY-ARCHITECTURE.md` - `04-IMPLEMENTATION-ROADMAP.md` -
`05-REPOSITORY-DEVELOPMENT-STRATEGY.md`

Update the relevant specification when an approved architectural or
product decision changes. Keep the README concise: project identity,
purpose, status, prerequisites, setup instructions and links to detailed
documentation.

## 5. Local Windows environment

The initial development environment is Windows 11 on an HP EliteBook 840
G3-class machine with an Intel Core i5-6300U, 16 GB RAM, integrated
Intel HD graphics and a 256 GB SSD.

Development choices must account for this hardware: - Avoid unnecessary
background services. - Do not install Docker, hypervisors or large
toolchains before the relevant phase requires them. - Check available
disk space before large downloads. - Prefer cached dependencies and
pinned versions. - Do not repeatedly download Electron or other large
binaries when the existing cache is valid. - Use optional dependencies
for heavyweight lab providers. - Use `npm.cmd` in PowerShell if
execution policy prevents the `npm` script shim from running.

Record actual Node.js, npm, Git, Docker and other tool versions before
relying on them. Do not assume a tool is installed because it was
discussed.

## 6. Package and dependency policy

-   Select compatible, supported versions deliberately.
-   Pin versions through the package manifest and lockfile.
-   Commit the lockfile used by the chosen package manager.
-   Do not mix package managers casually.
-   Review native module compatibility with the selected Electron and
    Node ABI.
-   Keep native dependencies only where they provide a necessary
    capability.
-   Avoid replacing a real dependency with a mock to make an import or
    build pass.
-   If a mock is used for a test, keep it isolated and clearly named.
-   Review production and development dependency advisories separately.
-   Do not run broad automated dependency upgrades without reviewing the
    diff and compatibility.

Before installing a large dependency, identify why it is needed,
approximate download size where available, and whether it can be
deferred.

## 7. AI Studio repository workflow

AI Studio may assist with code generation and repository edits, but
every change must be treated as a proposed patch and reviewed before
merging into `main`.

### Pre-phase verification

Before starting an authorised phase: 1. Confirm the correct GitHub
repository is connected (where Git metadata is available; note AI
Studio's imported snapshot may not include `.git`). 2. Confirm the
intended branch and commit on the local/GitHub side. 3. Confirm
existing repository structure, lockfile, and approved specifications are
present. 4. Ensure current local work is committed or backed up.

### Phase-level execution workflow

Development proceeds through **one comprehensive implementation prompt
per authorised phase**: 1. Divide the authorised phase into logical,
ordered internal stages with clear objectives, dependencies, and
deliverables. 2. Before each internal stage, inspect existing files,
imports, and dependencies. 3. Implement each stage in order without
requiring separate user authorisation between ordinary internal stages.
4. Run relevant checks for each stage and fix failures before advancing.
5. Perform phase-wide integration, regression, architectural, and
security audits once all stages are implemented. 6. Provide a
comprehensive phase completion report stating exact commands run,
results, verification categories, and unverified limitations. 7. Stop
and await explicit authorisation before starting the next phase.

If a genuinely significant architectural contradiction, destructive
change, or security blocker is discovered mid-phase, stop and explain it
rather than making an irreversible assumption.

### Local Git review and milestone testing

At phase boundaries (and meaningful Windows integration milestones): 1.
Review diffs, file paths, and lockfile changes locally. 2. Confirm no
mocks or placeholders replaced real required dependencies. 3. Sync the
reviewed changes into the local Windows working copy. 4. Run local
typecheck, tests, build, and milestone Windows runtime checks. 5. Commit
recoverable, verified units of work and protect `main`.

If Git/branch state cannot be verified directly inside AI Studio, record
that limitation explicitly rather than assuming branch alignment.

## 8. Mandatory implementation prompt rules

Every implementation prompt should instruct the coding assistant to: -
Inspect the existing repository before editing. - Reuse existing
services and types where appropriate. - Verify import paths and actual
filenames before writing imports. - Avoid inventing files, APIs, package
scripts or provider capabilities. - Avoid mocks, placeholders and
hardcoded fabricated data in production paths. - Never weaken security
controls to make a feature work. - Preserve existing functionality
unless a change is explicitly required. - Report files changed and
why. - Run the exact available checks and report failures honestly. -
Identify what was not tested. - Stop if a prerequisite or architecture
decision is unclear.

## 9. Import and path verification

Before completing a stage: - Verify every new import resolves to an
existing file or a file created in the same change. - Check extension
conventions used by the project. - Check path aliases and TypeScript
configuration. - Search for stale references after file moves. - Run
typecheck and build after changes.

A previous project issue involved an import pointing to a service
directory path that did not match the actual `index` entry point. This
project should explicitly verify real paths rather than infer them.

## 10. Testing and verification

Keep separate records for: - Typecheck. - Lint. - Unit tests. -
Integration tests. - Security tests. - Production build. - Packaged
application launch. - Windows runtime behaviour. - Provider-specific
behaviour.

A successful build does not prove that IPC, Docker, tools, isolation,
process cleanup or Windows-specific behaviour works at runtime.

For any failed test: 1. Preserve the exact error. 2. Identify the
responsible layer. 3. Reproduce the issue. 4. Fix the root cause. 5.
Rerun the narrow test. 6. Rerun relevant regression checks. 7. Document
remaining limitations.

## 11. Backups and Git hygiene

Before major phase work: - Confirm the current branch and commit. -
Ensure the working tree is understood. - Commit or back up stable
work. - Avoid editing generated build output unless explicitly
required. - Keep temporary files and local secrets out of Git. - Review
`.gitignore`. - Review staged files before every commit.

Suggested pre-commit review:

``` powershell
git status --short
git diff --check
git diff --stat
git diff
```

## 12. Secrets and privacy

-   Keep API keys and credentials out of source files.
-   Use environment variables or protected credential storage as
    appropriate.
-   Provide `.env.example` with placeholders only if needed.
-   Ignore local `.env` files and secret stores.
-   Scan staged changes for accidental secrets before committing.
-   Do not upload private logs, evidence or user data to AI services
    without explicit review.

## 13. Release and update strategy

-   Use versioned releases and release notes.
-   Build installers from a known commit.
-   Test install, launch, update, rollback or recovery, and uninstall.
-   Preserve user data during normal updates.
-   Verify downloaded update packages where supported.
-   Avoid updating automatically in the middle of a running lab.
-   Explain breaking changes and migration behaviour.

## 14. Development stage completion report

At the end of every stage, provide: - Objective and implementation
summary. - Files created, modified and removed. - Architecture
decisions. - Dependencies added, removed or changed. - Commands actually
run. - Test results with counts and failures. - Static versus runtime
verification classification. - Known limitations and unresolved
issues. - Security implications. - Recommended next stage.

## 15. Operating rule

The project advances only when the current stage has been reviewed and
its acceptance criteria are met. Do not skip verification because a
code-generation tool reports success. Preserve a stable, recoverable
repository throughout development.
