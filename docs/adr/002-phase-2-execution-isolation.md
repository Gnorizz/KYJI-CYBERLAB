# ADR 002 — Phase 2 Execution & Isolation Foundation

**Status:** Accepted  
**Phase:** Phase 2 — Execution & Isolation Foundation  
**Date:** 2026-12-22

## 1. Control-Plane Authorisation Boundary

All consequential operations must pass through a single main-process **ExecutionBroker** (`electron/execution/broker.service.ts`). No renderer component, IPC handler, AI service, or future workspace may directly invoke a provider or execution adapter.

In Phase 2, no live lab provider (Docker, Hyper-V, VirtualBox) or shell/tool runner is implemented. The default production adapter is `UnavailableExecutionAdapter`, which fails closed and never falls back to host execution.

## 2. Trusted Lab & Target Identity Model

Labs and targets live in SQLite (`labs`, `targets`) and are always resolved from trusted main-process state:
- Every `target` belongs to one `lab` via a foreign key (`lab_id`).
- Both `labs.topology_revision` and `targets.identity_revision` increment monotonically on meaningful state/network/scope changes.
- Updating a lab's topology, target attributes, or scope policy immediately revokes all `pending` and `granted` approvals bound to that lab/target so stale approvals can never be reused.

## 3. Default-Deny Scope Policy & Network Matching

`ScopePolicyService` enforces strict default deny:
- Empty scope (`lab_scopes`) = deny all operations.
- Wildcard hostnames (`*`, `*.example`), `/0` CIDRs, malformed ranges, and ambiguous targets are rejected.
- IPv4 and IPv6 matching uses deterministic `BigInt` bitmask arithmetic (`electron/execution/network-matcher.ts`), including IPv4-mapped IPv6 (`::ffff:a.b.c.d`) normalization so public addresses cannot bypass private-range checks.
- Public IP targets are denied by default (`allowPublicTargets` defaults to `false`).
- Scope is revalidated immediately prior to final execution authorisation.

## 4. Single-Use, Operation-Bound Approvals

`ApprovalService` binds every approval to:
- `labId` + `targetId`
- `topologyRevision` + `targetIdentityRevision`
- `operation` + canonical SHA-256 `requestDigest` (sorted-key deterministic JSON)
- `expiresAt` (bounded TTL)
- `token_hash` (SHA-256 digest of a 32-byte CSPRNG token; raw token is never written to logs or audit tables)

Consumption executes atomically inside a synchronous `better-sqlite3` transaction using:
```sql
UPDATE execution_approvals
   SET status = 'consumed', consumed_at = ?, updated_at = ?
 WHERE id = ? AND status = 'granted' AND consumed_at IS NULL AND expires_at > ?
```
Checking `changes === 1` guarantees that concurrent requests cannot double-consume an approval. Renderer-provided booleans such as `approved: true` are never accepted as proof of approval.

## 5. Job State Machine & Supervision

Execution jobs follow a strict 12-state machine (`proposed`, `awaiting_approval`, `rejected`, `authorised`, `queued`, `running`, `cancelling`, `cancelled`, `timed_out`, `completed`, `failed`, `cleanup_required`). Illegal transitions throw `IllegalJobTransitionError`.

`JobSupervisor` enforces:
- Concurrency ceiling (`maxConcurrentJobs`)
- Explicit per-operation timeout timers
- Idempotent cancellation via `AbortController`
- Bounded output and event buffers (`maxOutputBytes`, `maxEvents`)
- Startup reconciliation transitioning interrupted `queued`/`running`/`cancelling` jobs to `cleanup_required`
- Explicit distinction between **broker policy limits** and **provider-enforced limits** (no provider enforcement is claimed when no provider exists).

## 6. Persistent Local Security Audit Trail

`SecurityAuditService` writes append-oriented, parameterized, secret-redacted records to `security_audit_events` in SQLite (with indexes on `timestamp`, `event_type`, `job_id`, `lab_id`, `approval_id`). SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers guard against accidental modification from application code.

**Documented limitation:** A local SQLite database and triggers do **not** provide externally trusted or tamper-proof forensic storage against an administrator or attacker with local disk access.

Audit persistence failures fail closed during authorisation and execution transitions (the broker refuses to authorise or launch an operation when the audit record cannot be persisted).
