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
every change must be treated as a proposed patch.

Before implementation: 1. Confirm the correct GitHub repository is
connected. 2. Confirm the intended branch. 3. Compare the imported
branch and commit with GitHub. 4. Confirm the repository tree and
lockfile are present. 5. Confirm the tool has not silently substituted
mocks or removed native dependencies. 6. Ensure the current local work
is committed or backed up.

For each implementation stage: 1. Give AI Studio one bounded task. 2.
Require it to inspect existing files and imports before editing. 3.
Require a short plan and list of files to change. 4. Require
implementation without unrelated refactoring. 5. Require tests and
checks relevant to the change. 6. Require a report of exact commands run
and their results. 7. Review the diff and file paths locally. 8. Pull or
export the changes into the local working copy. 9. Run local typecheck,
tests and build. 10. Commit only after verification.

If AI Studio cannot switch to the intended branch, stop and resolve the
branch/import issue. Do not continue on an unintended branch and assume
the work is connected.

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
