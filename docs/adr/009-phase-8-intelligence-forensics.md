# ADR 009: Phase 8 — Intelligence, Digital Forensics & Investigation Engine

- **Status:** Accepted
- **Date:** 2026-12-24
- **Phase:** Phase 8 — Intelligence, Digital Forensics & Investigation Engine

## Context

Following Phases 1–7 (Desktop Foundation, Execution Broker, Cyber Range Engine, Mission Engine, First Real Operations + Phase 5.1 Remediation, Defensive Security, and Advanced Multi-Host Environments), KYJI CYBERLAB needed an integrated, offline-first digital forensics, network packet analysis, IOC correlation, dual-timestamp timeline reconstruction, and immutable reporting subsystem.

## Decision

1. **Single Authorization Boundary (No Second Broker):**
   All live container-scoped evidence acquisitions route exclusively through the existing `ExecutionBroker` with `operation: 'evidence-read'`, default-deny lab scope checks, single-use approvals, and isolated internal network verification against `lab_networks`. Host filesystems, Windows OS paths, host NICs, and public targets are permanently excluded.

2. **Additive SQLite Schema v9 (`009_intelligence_forensics.ts`):**
   Adds 13 tables (`forensic_cases`, `forensic_evidence`, `forensic_evidence_links`, `forensic_acquisition_jobs`, `forensic_file_analyses`, `forensic_network_captures`, `forensic_network_sessions`, `forensic_iocs`, `forensic_ioc_matches`, `forensic_timeline_events`, `forensic_correlations`, `forensic_findings`, `forensic_reports`) plus SQLite immutability triggers (`trg_forensic_evidence_immutable_provenance` and `trg_forensic_reports_immutable`).
   *Honest limitation:* Local SQLite triggers and SHA-256 digests protect against accidental in-app modification and detect out-of-band tampering via re-verification, but do not defend against an OS administrator with direct disk access rewriting both content and triggers/digests.

3. **Zero-Dependency Safe Parsers & PDF 1.4 Export:**
   - Static file analysis (`electron/forensics/file-analyzer.ts`): magic-byte/MIME detection, SHA-256, Shannon entropy, safe ZIP central-directory inspection (never decompresses), TAR header inspection, safe PDF dictionary scanning (flags `/JavaScript`/`/OpenAction`/`/Launch` without execution), redacted text excerpts, and deterministic IOC candidate extraction.
   - Binary PCAP/PCAPNG parser (`electron/forensics/pcap-parser.ts`): bounds-checked parser supporting Ethernet II/VLAN, Linux SLL, Raw IPv4/IPv6, TCP/UDP/ICMP/ARP, DNS query/answer/TXT dissection, redacted HTTP/1.x metadata, TLS ClientHello version & SNI extraction, and session reconstruction. Encrypted TLS payloads remain opaque.
   - Pure zero-dependency PDF 1.4 generator (`buildForensicPdf()`) producing standards-compliant multi-page documents with Courier font and exact `xref` tables, paired with secret-redacted JSON exports.

4. **Offline-Only Threat Intelligence & Epistemic Rigor:**
   - `OfflineThreatIntelProvider` enforces zero external uploads, cloud calls, or external threat-intel feed queries (`externalFeedsEnabled: false`).
   - All evidence, analyses, correlations, and findings preserve explicit origin (`reference-pack`, `live-lab-acquisition`, `imported-artefact`, `kyji-telemetry`) and epistemic classifications (`observed-fact`, `parsed-fact`, `derived-finding`, `analyst-interpretation`, `hypothesis`).
   - Dual-timestamp normalization (`normalizeTimestamp()`) retains both raw source timestamps and normalized UTC values alongside `timestampConfidence` (`exact-utc`, `converted-offset`, `local-assumed`, `ambiguous`, `missing`).

5. **Workspaces, IPC `1.7.0`, and Corporate Case Packs:**
   - IPC API bumped from `1.6.0` to `1.7.0` with 22 narrow, Zod-validated `forensic*` channels (112 total channels; zero shell, exec, or arbitrary filesystem channels).
   - Enabled **Digital Forensics** and **Reports & Research** workspaces (now **8 of 9** available; **AI Assistant** remains `'not-implemented'`).
   - Added 4 realistic corporate investigation packs and 4 matching missions (`total: 20`; `15 fixture-only`, `5 docker-lab`): Meridian Financial Group (`OPERATION: BLACK LEDGER`), Northbridge Logistics (`OPERATION: INSIDER SIGNAL`), Helios Energy Partners (`OPERATION: GHOST TRAFFIC`), and Vanguard Biometrics (`OPERATION: LAST KNOWN STATE`).

## Consequences & Verification Limits

- Zero new runtime npm dependencies were added in Phase 8.
- Automated checks (`typecheck`, `lint`, `vitest` 29/29 files / 173/173 tests, renderer/main/preload `build`, Playwright `--list`, static security audit) pass on headless Linux.
- Windows 11 Electron GUI interaction, live Docker Desktop container acquisitions, live `tcpdump` packet capture inside lab containers, and NSIS packaging were **not** runtime-verified in this container and require local Windows verification.
