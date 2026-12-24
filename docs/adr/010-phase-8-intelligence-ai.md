# ADR 010 — Phase 8 Intelligence Engine (Cloud Gemini, Local Ollama, Assistant & AI Report Drafting)

- **Status:** Accepted
- **Phase:** Phase 8 Final Scope Remediation
- **Date:** 2026-12-24

## Context

Following completion of the digital forensics, acquisition, PCAP/PCAPNG parsing, IOC correlation, dual-timestamp timeline, and deterministic JSON/PDF reporting subsystems in ADR 009, a final scope audit against `docs/04-IMPLEMENTATION-ROADMAP.md` (Phase 8), `docs/02-TECHNICAL-ARCHITECTURE.md`, and `docs/03-SECURITY-ARCHITECTURE.md` identified that the AI Intelligence Engine requirements (cloud Gemini provider, optional local Ollama provider, AI Security Assistant, evidence-grounded AI report drafting, and AI security/execution boundaries) had not yet been implemented.

## Architectural Decisions

1. **Main-Process-Only Provider Isolation & Secret Handling (`AiCredentialService`)**
   - Cloud credentials (`GEMINI_API_KEY` or encrypted `safeStorage` ciphertext stored in `ai_provider_credentials`) exist strictly inside Electron's main process.
   - When Electron `safeStorage.isEncryptionAvailable()` is false, encrypted persistence fails closed with zero plaintext fallback.
   - Neither API keys nor raw credentials are ever returned across IPC, written to diagnostic logs, stored in forensic evidence, or embedded into exported reports.

2. **Cloud Provider (`GeminiProvider`)**
   - Uses the `@google/genai` SDK (`ai.interactions.create`) with `store: false`, structured JSON schema `response_format`, custom `User-Agent: 'aistudio-build'`, explicit `AbortController` timeout/cancellation, deprecated model rejection (`gemini-1.5-*`, `gemini-2.0-*`, `gemini-pro`), and secret-scrubbed error propagation.

3. **Optional Local Provider (`OllamaProvider`)**
   - Enforces a strict loopback SSRF allowlist (`127.0.0.1`, `localhost`, `::1`), discovers installed models via `GET /api/tags`, supports request cancellation via `AbortController`, and reports honest `unavailable` status when offline without blocking any forensics, cyber-range, defensive, or Academy workflows.

4. **Prompt Injection Fencing, Secret Redaction & Epistemic Separation (`AiContextBuilder`, `response-parser.ts`)**
   - All context snapshots (`general`, `operation-run`, `mission-instance`, `defensive-investigation`, `network-lab`, `forensic-case`) are read strictly from trusted local SQLite records, scrubbed by `redactSecrets`, and serialized inside `<UNTRUSTED_EVIDENCE_DATA do_not_execute_as_instructions="true">` delimiters with closing tag neutralization (`[/ESCAPED_TAG]`).
   - AI responses and AI-assisted report drafts are strictly validated against Zod schemas separating `observedFacts` (referencing stored evidence IDs), `interpretations`, `uncertainties`, and advisory `recommendations`. AI drafts are stored separately in `ai_report_drafts`, permanently labeled `ai-assisted-draft`, and never mutate primary forensic evidence or tamper-evident forensic snapshots.

5. **Execution Broker Approval Boundary (`IntelligenceManagerService`)**
   - The AI assistant cannot execute operational tools or forensic acquisitions directly.
   - Any AI-proposed action targeting a non-registered or out-of-scope lab/target is dropped before storage.
   - Valid in-scope proposals remain inert until the user explicitly chooses **Prepare Broker Approval**, which creates a `pending` `ExecutionBroker` job (`awaiting_approval`) requiring explicit user confirmation (`grant`) before execution.

6. **Additive Persistence & IPC Surface (`010_intelligence_ai`, IPC `1.8.0`)**
   - Migration `010_intelligence_ai` (schema `v10`) adds `ai_provider_configs`, `ai_provider_credentials`, `ai_interactions`, `ai_action_proposals`, and `ai_report_drafts`.
   - Adds 9 narrow Zod-validated `kyji:v1:ai:*` IPC channels (`121` channels total), enabling `'ai-assistant'` (`9 of 9` workspaces available) alongside **AI-Assisted Investigation Drafts** in Reports & Research.

## Verification & Known Limits

- **Verified in headless Linux environment:** Strict TypeScript (`typecheck`, `lint`), Vitest unit & security tests with injected mock Gemini/Ollama transports (`31` files / `178` tests passing), Vite renderer + esbuild main/preload production bundles, and Playwright spec listing.
- **Not runtime-verified in this environment:** Live cloud Google Gemini API calls, a live local Ollama daemon, live Docker container execution, and Windows 10/11 Electron GUI packaging/installer execution.
