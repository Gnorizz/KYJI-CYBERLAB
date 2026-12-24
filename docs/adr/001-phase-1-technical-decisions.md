# ADR 001 — Phase 1 Technical Decisions

**Status:** Accepted  
**Phase:** Phase 1 — Desktop Foundation  
**Date:** 2026-12-22

## 1. SQLite Driver Selection: `better-sqlite3` (`12.11.1`)

### Options Evaluated

| Option | Pros | Cons | Verdict |
| :--- | :--- | :--- | :--- |
| **`better-sqlite3`** | Synchronous, very fast, low RAM overhead, full WAL + `FULL` synchronous mode, built-in online `.backup()` API, ships `prebuild-install` binaries for Windows/Linux/Electron, widely adopted in Electron desktop apps. | Native C++ addon (`NODE_MODULE_VERSION` ABI). Requires ABI rebuild when switching between host Node.js (Vitest) and Electron runtime. | **Selected** |
| **`sql.js` (WASM)** | Zero native ABI friction; runs anywhere. | Loads entire DB in memory; requires manual full-file serialization on every write (crash/corruption risk without temp-swap); no native WAL concurrency; weaker scaling for future evidence/audit tables. | Rejected |
| **Node `node:sqlite`** | Built into newer Node.js versions; zero external deps. | Still experimental/inconsistent across Electron releases; lacks mature `.backup()` API and cross-Electron stability guarantees. | Rejected |
| **`sqlite3`** | Established callback API. | Still requires native ABI rebuilds; slower/more ergonomic friction; lacks built-in online `.backup()` helper. | Rejected |

### ABI Strategy
- `postinstall` does **not** force `electron-rebuild`, so `npm test` runs directly against host Node.js on both Linux and Windows.
- `npm run rebuild:native` is provided for local Electron dev launches when Electron's ABI differs from host Node.
- `electron-builder.yml` sets `asarUnpack` for `better-sqlite3`, `bindings`, and `file-uri-to-path`, with `npmRebuild: true` during Windows packaging.
- All database access is encapsulated in `electron/services/database.service.ts` and `electron/services/settings.service.ts`, isolating the driver from the rest of the codebase.

## 2. Build Architecture: Vite 7 + esbuild CJS Bundles

- **Renderer (`src/`):** Built with **Vite `7.3.8`**, `@vitejs/plugin-react` `5.2.0`, `@tailwindcss/vite` `4.1.18`, `base: './'` for `file://` loading in packaged Electron builds.
- **Main & Preload (`electron/`):** Bundled with **esbuild `0.28.2`** (`scripts/build-electron.mjs`) into CommonJS (`.cjs`) files: `dist-electron/main/index.cjs` and `dist-electron/preload/index.cjs`.
  - Sandboxed Electron preload scripts (`sandbox: true`) work most reliably with CommonJS output when keeping `electron` external.
  - `better-sqlite3` and `electron` remain external `require()` calls in main; all internal TypeScript path aliases (`@shared/*`, `@database/*`) are resolved cleanly at build time.
- **Typechecking:** Separate strict TypeScript projects (`tsconfig.json`, `tsconfig.electron.json`, `tsconfig.test.json`) with `noUncheckedIndexedAccess`, `noUnusedLocals`, and `noUnusedParameters`.
- **Single lockfile policy:** npm is the sole package manager; `package-lock.json` is the authoritative lockfile when generated/committed locally.

## 3. Content Security Policy (Dual-Mode Strategy)

- **Production Electron:** Enforces strict CSP (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'none'`) via **both** Electron `webRequest.onHeadersReceived` HTTP headers and a Vite build-only `<meta http-equiv="Content-Security-Policy">` injection in `dist/index.html`.
- **Development:** Applies the dev-mode policy via Electron `onHeadersReceived` allowing loopback Vite HMR only. The build-only `<meta>` plugin avoids blocking Vite React Fast Refresh during local dev or browser preview.
- **Offline Fonts:** No CDN fonts are loaded; the design system uses local Windows-first system typography stacks so the app renders crisply offline with zero external network requests.

## 4. Pinned Baseline Versions

Versions were deliberately pinned to mature, mutually compatible lines rather than bleeding-edge majors:
- Electron `39.8.10` (avoiding newest major churn)
- TypeScript `5.9.3` (avoiding TS 7 major transition)
- Zod `4.6.7` (upgraded from `3.25.76` to remediate GHSA-mrhx-c7xc-m3w5)
- React `19.1.1` / Vite `7.3.8` / Tailwind CSS `4.1.18` / Vitest `4.1.12` (peer-aligned)
- `electron-builder` `26.18.0` / `@playwright/test` `1.66.1`

## 5. Deferred Decisions (Unchanged)

Per governance approval, decisions for later phases remain deferred:
- Phase 2: approval-token binding, execution authorisation, and audit integrity.
- Phase 3: Docker integration, provider detection, and isolation networking.
- Phase 4: mission format, schema validation, and integrity.
- Phase 5: terminal, PTY, and tool execution architecture.
- Phase 8: AI provider security, OS-protected credential handling, and local AI networking.

## 6. Known Phase 1 Limitations

- Windows x64 installer packaging (`electron-builder`) and Electron GUI launch are configured but **not runtime-verified** in headless Linux/AI Studio.
- Playwright `_electron` smoke test is authored (`tests/e2e/electron-smoke.spec.ts`) but **not executed** without a display server and Electron-ABI native rebuild.
- Diagnostic JSONL logs are operational debugging logs only, not a tamper-proof forensic audit system.
