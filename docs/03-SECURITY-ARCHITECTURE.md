# KYJI CYBERLAB

## Security Architecture Specification

**Version:** 1.0\
**Status:** Approved baseline

------------------------------------------------------------------------

## 1. Purpose

This document defines the minimum security architecture for KYJI
CYBERLAB. Because the product runs cybersecurity tools and manages lab
environments, security controls are foundational requirements, not
optional enhancements.

## 2. Security objectives

-   Prevent unauthorised operations against host systems or external
    targets.
-   Keep lab execution isolated from the host and from unrelated labs.
-   Ensure every operation has a validated target, scope and permission.
-   Prevent renderer compromise from becoming unrestricted host access.
-   Protect credentials, API keys and evidence.
-   Preserve trustworthy audit and evidence provenance.
-   Fail safely when isolation or policy cannot be verified.

## 3. Threat model

Assume that: - A renderer component may contain a vulnerability or
become compromised. - Mission packages, tool output, AI responses and
imported files may be malicious. - Users may accidentally select the
wrong target. - A provider may be unavailable, misconfigured or
partially fail. - A process may hang, crash or ignore cancellation. - A
dependency download may be tampered with. - A lab may attempt to access
host resources or another lab. - Logs and evidence may contain sensitive
information.

The design must reduce the impact of these conditions.

## 4. Trust boundaries

1.  **Renderer boundary:** untrusted UI input must not be treated as
    authority.
2.  **Preload/IPC boundary:** only explicitly exposed, validated
    operations are allowed.
3.  **Main-process boundary:** privileged orchestration and policy
    enforcement.
4.  **Execution-broker boundary:** approved jobs only, with bounded
    permissions.
5.  **Lab boundary:** container or VM environment with restricted host
    access.
6.  **External provider boundary:** Docker, VM managers, AI providers
    and downloaded dependencies are separate trust domains.
7.  **Content boundary:** mission files, reports, imported data and AI
    output are untrusted until validated.

Every crossing must have a defined schema, validation step and failure
behaviour.

## 5. Electron security

Required baseline: - `contextIsolation: true`. -
`nodeIntegration: false`. - Renderer sandboxing enabled where
compatible. - A narrow preload API with explicit methods. - No generic
renderer-to-main shell or filesystem bridge. - Validate IPC sender
identity and expected window/frame for every privileged handler. -
Validate every IPC payload using runtime schemas. - Apply a restrictive
Content Security Policy. - Avoid remote content in privileged
application windows. - Keep Electron and dependencies patched through
controlled upgrades. - Treat navigation, new windows and webview
creation as restricted capabilities.

A privileged IPC handler must never omit sender validation simply
because another handler performs it.

## 6. Execution broker and authorisation

All tool execution and consequential lab actions must pass through one
central broker or equivalent policy-enforced service.

Before execution, validate: - The selected lab exists and is active. -
The target belongs to that lab. - The requested operation is
supported. - The target is inside the lab's explicit allowlist/scope. -
The required provider and isolation state are healthy. - The user has
the necessary permission. - Required approval has been obtained. -
Timeout and resource limits are defined.

Renderer-provided strings must not be trusted as proof of scope. Resolve
target identity and policy from trusted application state.

If any check fails, reject the request. Do not fall back to executing on
the host.

## 7. Scope enforcement

Every mission and free lab must define an explicit scope. Scope should
include stable lab target identifiers and, where relevant, permitted
network ranges, hostnames, ports and operation categories.

Controls: - Default deny. - No implicit wildcard scope. - No public
target by default. - Revalidate scope immediately before execution. -
Prevent target substitution between approval and execution. - Record
scope decisions in the audit trail. - Stop or reject operations if the
lab topology changes and invalidates the approval.

An educational scenario mentioning a real organisation does not confer
authorisation to test it. Initial scenarios should use fictional
identities and controlled targets.

## 8. Isolation requirements

### Containers

-   Prefer rootless operation where supported and practical.
-   Do not use privileged containers by default.
-   Do not mount the host filesystem broadly.
-   Do not mount the Docker socket inside target containers.
-   Restrict capabilities, devices, network exposure and resource use.
-   Use dedicated lab networks.
-   Avoid host networking unless a documented, reviewed requirement
    exists.
-   Apply CPU, memory, process and storage limits.
-   Keep target images version-pinned and sourced from trusted
    registries.
-   Provide cleanup and orphan detection.

### Virtual machines

When VM support is introduced: - Use isolated virtual networks by
default. - Avoid bridged access to external networks unless explicitly
justified and approved. - Use snapshots for repeatability and
recovery. - Limit shared folders, clipboard and device passthrough. -
Document hypervisor-specific security assumptions. - Validate VM state
before allowing operations.

### Simulation provider

A simulation provider is not an isolation substitute for real execution.
It must identify itself as simulation and cannot claim to have executed
commands or observed actual systems.

## 9. Host protection

-   Never provide unrestricted host shell access through the lab
    terminal.
-   Do not allow lab commands to escape to host execution through
    fallback logic.
-   Keep application data directories and permissions controlled.
-   Avoid unnecessary administrator privileges.
-   Explain any feature that genuinely requires elevation before
    requesting it.
-   Ensure stop, reset and application shutdown paths clean up owned
    resources.
-   Detect and report processes or resources that could not be stopped.

## 10. Tool and dependency security

-   Use trusted, documented download sources.
-   Verify checksums or signatures when available.
-   Pin supported versions and record provenance.
-   Do not execute downloaded content before validation.
-   Display dependency name, version, source and download size.
-   Make installation explicit and cancellable.
-   Do not silently replace a missing real tool with a mock.
-   Keep development and runtime dependencies appropriately separated.
-   Review transitive dependency risks and update advisories.

## 11. AI security

AI providers and their outputs are untrusted.

-   AI cannot grant permissions or change scope.
-   AI cannot bypass the execution broker.
-   AI-generated commands require normal validation and user approval.
-   Do not send secrets, tokens, private keys or unnecessary host data
    to providers.
-   Redact sensitive content before provider requests.
-   Treat prompt injection in tool output, web content, mission text and
    files as untrusted data.
-   Distinguish AI inference from measured facts.
-   Label generated explanations and recommendations.
-   Keep provider credentials in protected storage and out of source
    control and logs.

## 12. Secrets and configuration

-   Never commit API keys, passwords, tokens, private keys or signing
    credentials.
-   Provide an example configuration containing placeholders only.
-   Use OS-protected credential storage where appropriate.
-   Redact secrets from logs, reports and AI context.
-   Do not store secrets in renderer-accessible settings or
    localStorage.
-   Rotate credentials if accidental exposure is suspected.

## 13. Evidence integrity and chain of custody

For each evidence artifact, record as appropriate: - Unique evidence
ID. - Source lab, target and acquisition method. - Acquisition
timestamp. - Operator or initiating action. - Original filename and
media type. - Size and cryptographic hash. - Transformations or
processing steps. - Access and export events.

Preserve original evidence where possible. Derived artefacts must be
linked to their source and labelled as derived. Hash verification
failures must be visible and must not be silently ignored.

## 14. Audit logging

Record security-relevant events, including: - Lab creation and
destruction. - Provider changes and health failures. - Scope decisions
and approvals. - Tool execution requests and outcomes. - Cancellation
and timeout. - Dependency installation. - Evidence acquisition and
export. - AI-generated action proposals and user decisions. - Policy
denials and recovery actions.

Logs must not contain secrets. Audit records should be append-oriented
and protected against accidental modification. If tamper-evident
chaining is implemented, document its limitations; a local hash chain
alone is not equivalent to an externally trusted audit system.

## 15. Failure and recovery behaviour

The system must fail closed when: - Sender validation fails. - Lab
identity or scope cannot be resolved. - Provider isolation state is
unknown. - Approval is missing or expired. - Resource limits cannot be
enforced. - A dependency cannot be verified. - A required safety service
is unavailable.

Recovery procedures should: - Cancel active jobs where safe. - Stop
owned lab resources. - Reconcile provider state on restart. - Identify
orphaned resources. - Preserve relevant audit information. - Avoid
destructive cleanup of resources not owned by the application.

## 16. Security testing

Required test categories: - IPC sender spoofing and invalid frame
tests. - Renderer privilege-boundary tests. - Scope bypass and target
substitution tests. - Approval bypass and stale approval tests. -
Container network and mount isolation tests. - Resource exhaustion and
timeout tests. - Cancellation and orphan-process tests. - Malicious
mission and imported-content tests. - AI prompt-injection and
unsafe-action tests. - Secret leakage scans. - Evidence hash and
provenance tests. - Dependency integrity and update tests.

## 17. Release security gate

A release must not proceed with: - Known critical security defects. -
Unresolved high-risk privilege-boundary defects. - Uncontrolled host
command execution. - Scope enforcement bypasses. - Unverified downloads
executed automatically. - Secret exposure. - Misleading
simulated-as-real results. - Unreliable cleanup of lab resources.

All findings must have a documented severity, owner, remediation or
accepted-risk decision, and verification evidence.
