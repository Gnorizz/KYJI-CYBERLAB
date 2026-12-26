import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { computeExecutionRequestDigest } from '@electron/execution/canonical';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import type { ExecutionAdapter } from '@electron/execution/adapter';
import { ForensicAcquisitionService } from '@electron/forensics/acquisition.service';
import { ForensicEvidenceStore } from '@electron/forensics/evidence-store';
import { AiContextBuilder } from '@electron/intelligence/context-builder';
import { OllamaProvider, validateLocalOllamaEndpoint } from '@electron/intelligence/ollama-provider';
import { parseAndSanitizeAiOutput } from '@electron/intelligence/response-parser';
import { LabSessionService } from '@electron/operations/lab-session.service';
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import type { LabProvider } from '@electron/range/provider';
import { attachCspHeaders, buildContentSecurityPolicy, normalizeDevServerOrigin } from '@electron/security/csp';
import { redactSecretsText, redactString } from '@electron/security/redaction';
import { DatabaseService } from '@electron/services/database.service';
import { injectProductionCspMeta } from '../../vite.config';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

function createMockAdapter(): ExecutionAdapter {
  return {
    providerId: 'mock-isolated',
    label: 'Mock Isolated Provider',
    checkReadiness: async () => ({
      available: true,
      isolationVerified: true,
      enforcesResourceLimits: true,
      providerId: 'mock-isolated',
      label: 'Mock Isolated Provider',
    }),
    execute: async () => ({
      success: true,
      executionTruth: 'simulated',
      exitCode: 0,
    }),
    cleanup: async () => ({ verified: true, detail: 'Clean' }),
  };
}

describe('Antigravity Audit Remediation Security Regression Suite', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];
  const openServers: http.Server[] = [];

  afterEach(async () => {
    while (openServers.length > 0) {
      const server = openServers.pop()!;
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function initStack() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'remediation.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
    });
    openDbs.push(database);
    await database.initialize();

    const audit = new SecurityAuditService(database);
    const identity = new IdentityService(database, audit);
    const scopePolicy = new ScopePolicyService(database, identity, audit);
    const approvals = new ApprovalService(database, identity, audit);
    const supervisor = new JobSupervisor();
    const adapter = createMockAdapter();
    const broker = new ExecutionBroker({
      database,
      identity,
      scopePolicy,
      approvals,
      audit,
      supervisor,
      adapter,
    });

    const lab = identity.registerLab({
      id: 'lab-sec-1',
      name: 'Remediation Lab',
      providerId: 'mock-isolated',
      lifecycleState: 'running',
    });
    const target = identity.registerTarget({
      id: 'tgt-sec-1',
      labId: lab.id,
      name: 'Target Web',
      targetType: 'linux-host',
      lifecycleState: 'ready',
      ipAddress: '172.28.10.10',
      hostname: 'web.corp.lab',
      providerRef: 'ctr-sec-1',
      allowedPorts: [80, 443],
    });
    scopePolicy.setLabScope({
      labId: lab.id,
      allowedTargetIds: [target.id],
      allowedOperations: ['inspect', 'evidence-read', 'network-discovery'],
      allowedCidrs: ['172.28.10.0/24'],
      allowedHostnames: ['web.corp.lab'],
      allowedPorts: [80, 443],
      allowPublicTargets: false,
    });

    return { ws, database, audit, identity, scopePolicy, approvals, broker, lab, target };
  }

  describe('Finding 2: Execution Broker IP-form requestedHost & request digest binding', () => {
    it('allows only matching in-scope IP and denies pivoting, public, mapped, ambiguous, and mismatched host overrides', async () => {
      const { scopePolicy, lab, target } = await initStack();

      // Valid matching subnet IP
      expect(
        scopePolicy.evaluate({
          labId: lab.id,
          targetId: target.id,
          operation: 'inspect',
          requestedHost: '172.28.10.10',
        }),
      ).toMatchObject({ allowed: true, reasonCode: 'ALLOW_SCOPED' });

      // Private IP inside SAME subnet but NOT target's authoritative IP (pivot attempt)
      expect(
        scopePolicy.evaluate({
          labId: lab.id,
          targetId: target.id,
          operation: 'inspect',
          requestedHost: '172.28.10.99',
        }),
      ).toMatchObject({ allowed: false, reasonCode: 'DENY_NETWORK_OUT_OF_SCOPE' });

      // Private IP outside authorized subnet
      expect(
        scopePolicy.evaluate({
          labId: lab.id,
          targetId: target.id,
          operation: 'inspect',
          requestedHost: '10.99.0.5',
        }),
      ).toMatchObject({ allowed: false, reasonCode: 'DENY_NETWORK_OUT_OF_SCOPE' });

      // Public IPv4, public IPv6, and IPv4-mapped IPv6
      for (const publicIp of ['8.8.8.8', '2001:4860:4860::8888', '::ffff:8.8.8.8']) {
        expect(
          scopePolicy.evaluate({
            labId: lab.id,
            targetId: target.id,
            operation: 'inspect',
            requestedHost: publicIp,
          }),
        ).toMatchObject({ allowed: false, reasonCode: 'DENY_PUBLIC_TARGET_PROHIBITED' });
      }

      // IPv4-mapped private IP mismatching target IP
      expect(
        scopePolicy.evaluate({
          labId: lab.id,
          targetId: target.id,
          operation: 'inspect',
          requestedHost: '::ffff:172.28.10.99',
        }),
      ).toMatchObject({ allowed: false, reasonCode: 'DENY_NETWORK_OUT_OF_SCOPE' });

      // Invalid / ambiguous IP encodings
      for (const badHost of ['0x08080808', '134744072', '10.0.0.01', '127.1', '172.28.10.10%eth0', '172.28.10.10/24']) {
        const decision = scopePolicy.evaluate({
          labId: lab.id,
          targetId: target.id,
          operation: 'inspect',
          requestedHost: badHost,
        });
        expect(decision.allowed).toBe(false);
      }

      // Hostname mismatch against target.hostname
      expect(
        scopePolicy.evaluate({
          labId: lab.id,
          targetId: target.id,
          operation: 'inspect',
          requestedHost: 'other.corp.lab',
        }),
      ).toMatchObject({ allowed: false, reasonCode: 'DENY_HOSTNAME_OUT_OF_SCOPE' });

      // Partially overlapping unauthorized CIDR
      expect(
        scopePolicy.evaluate({
          labId: lab.id,
          targetId: target.id,
          operation: 'network-discovery',
          requestedSubnetCidr: '172.28.10.0/23',
        }),
      ).toMatchObject({ allowed: false, reasonCode: 'DENY_NETWORK_OUT_OF_SCOPE' });

      // Canonical digest binds requestedHost, requestedPort, and requestedSubnetCidr
      const baseDigest = computeExecutionRequestDigest({
        labId: lab.id,
        targetId: target.id,
        topologyRevision: 1,
        targetIdentityRevision: 1,
        operation: 'inspect',
        parameters: {},
        requestedHost: '172.28.10.10',
        requestedPort: 80,
      });
      const alteredDigest = computeExecutionRequestDigest({
        labId: lab.id,
        targetId: target.id,
        topologyRevision: 1,
        targetIdentityRevision: 1,
        operation: 'inspect',
        parameters: {},
        requestedHost: '172.28.10.10',
        requestedPort: 443,
      });
      expect(baseDigest).not.toBe(alteredDigest);
    });

    it('rejects top-level override mismatches, post-approval overrides, stale revisions, and renderer trust overrides', async () => {
      const { broker, identity, lab, target } = await initStack();

      // Trust override rejected
      await expect(
        broker.submitJob({
          labId: lab.id,
          targetId: target.id,
          operation: 'inspect',
          approved: true,
        } as never),
      ).rejects.toThrow(/trust|override|approved/i);

      // Mismatch between top-level requestedHost and parameters.requestedHost
      await expect(
        broker.submitJob({
          labId: lab.id,
          targetId: target.id,
          operation: 'inspect',
          requestedHost: '172.28.10.10',
          parameters: { requestedHost: '172.28.10.99' },
        }),
      ).rejects.toThrow(/does not match/i);

      // Submit valid approval-gated job bound to port 80 & host 172.28.10.10
      const submitted = await broker.submitJob({
        labId: lab.id,
        targetId: target.id,
        operation: 'inspect',
        requestedHost: '172.28.10.10',
        requestedPort: 80,
        requiresApproval: true,
      });
      broker.decideApproval({ approvalId: submitted.approval!.id, decision: 'grant' }, 'local-user');

      // Attempt to override host post-approval
      await expect(
        broker.executeAuthorisedJob({
          jobId: submitted.job.id,
          approvalId: submitted.approval!.id,
          approvalToken: submitted.approvalToken!,
          requestedHost: '8.8.8.8',
        }),
      ).rejects.toThrow(/does not match/i);

      // Attempt to override port post-approval
      await expect(
        broker.executeAuthorisedJob({
          jobId: submitted.job.id,
          approvalId: submitted.approval!.id,
          approvalToken: submitted.approvalToken!,
          requestedPort: 443,
        }),
      ).rejects.toThrow(/does not match/i);

      // Mutate target identity revision post-approval
      identity.updateTarget(target.id, { allowedPorts: [80] });
      await expect(
        broker.executeAuthorisedJob({
          jobId: submitted.job.id,
          approvalId: submitted.approval!.id,
          approvalToken: submitted.approvalToken!,
        }),
      ).rejects.toThrow(/changed after approval/i);
    });
  });

  describe('Finding 4: Forensic acquisition path security & pcap integer bounds', () => {
    it('blocks traversal, encoded, Windows, UNC, control, symlink-prefix-escape paths and emits symlink guard argv', async () => {
      const { database, identity, audit, broker, lab, target } = await initStack();
      const db = database.getConnection();
      db.prepare(`
        INSERT INTO lab_networks (id, lab_id, name, subnet_cidr, isolation_mode, state, created_at, updated_at)
        VALUES ('net-1', ?, 'kyji-net', '172.28.10.0/24', 'isolated-internal', 'active', datetime('now'), datetime('now'))
      `).run(lab.id);
      db.prepare(`
        INSERT INTO forensic_cases (id, case_number, title, organisation, severity, status, lab_id, description, created_at, updated_at)
        VALUES ('case-1', 'CASE-001', 'Path Test', 'Lab Org', 'high', 'open', ?, 'desc', datetime('now'), datetime('now'))
      `).run(lab.id);

      const capturedArgvs: string[][] = [];
      const mockProvider: LabProvider = {
        providerId: 'mock-isolated',
        providerKind: 'docker',
        displayName: 'Mock Isolated',
        inspectStatus: async () => ({
          providerId: 'mock-isolated',
          providerKind: 'docker',
          displayName: 'Mock Isolated',
          available: true,
          daemonRunning: true,
          version: 'mock',
          detail: 'ok',
          checkedAt: new Date().toISOString(),
        }),
        inspectLocalImage: async () => ({ exists: true, reference: 'mock:latest' }),
        createNetwork: async () => { throw new Error('unused'); },
        inspectNetwork: async () => ({
          providerNetworkId: 'net-1',
          name: 'kyji-net',
          driver: 'bridge',
          subnetCidr: '172.28.10.0/24',
          internal: true,
          labels: { 'kyji.managed': 'true', 'kyji.lab_id': lab.id, 'kyji.resource_type': 'network' },
        }),
        createTarget: async () => { throw new Error('unused'); },
        startTarget: async () => {},
        stopTarget: async () => {},
        removeTarget: async () => {},
        removeNetwork: async () => {},
        listManagedNetworks: async () => [],
        listManagedTargets: async () => [],
        inspectTarget: async () => ({
          providerResourceId: 'ctr-sec-1',
          resourceType: 'container',
          name: 'ctr-sec-1',
          state: 'running',
          labels: { 'kyji.managed': 'true', 'kyji.lab_id': lab.id, 'kyji.target_id': target.id, 'kyji.resource_type': 'container' },
          networks: [{ networkId: 'net-1', networkName: 'kyji-net', ipAddress: '172.28.10.10' }],
        }),
        runScopedOperation: async (req: { argv: readonly string[] }) => {
          capturedArgvs.push([...req.argv]);
          return {
            ok: true,
            executionTruth: 'simulated',
            exitCode: 0,
            stdout: 'ok-file-content',
            stderr: '',
            truncated: false,
            timedOut: false,
            cancelled: false,
          };
        },
      } as unknown as LabProvider;

      const acqService = new ForensicAcquisitionService({
        database,
        identity,
        broker,
        provider: mockProvider,
        evidenceStore: new ForensicEvidenceStore(database, audit),
        audit,
      });

      const adversarialPaths = [
        '/var/log/../../etc/shadow',
        '/var/log/%2e%2e/etc/shadow',
        '/var/log/sub\\file',
        'C:\\Windows\\System32\\drivers\\etc\\hosts',
        '\\\\server\\share\\file.log',
        '/var/log/bad\0name',
        '/var/log/bad\nname',
        '/etc/hostname/extra',
        '/var/log//syslog',
        '/var/log/',
        '/var/log/./syslog',
        '/etc/passwd',
      ];

      for (const badPath of adversarialPaths) {
        await expect(
          acqService.requestAcquisition(
            {
              caseId: 'case-1',
              labId: lab.id,
              targetId: target.id,
              kind: 'selected-file',
              requestedPath: badPath,
            },
            'local-user',
          ),
        ).rejects.toThrow();
      }

      // Exact allowed metadata file & canonical /var/log/syslog pass validation and use symlink-guarded argv
      const ticket = await acqService.requestAcquisition(
        {
          caseId: 'case-1',
          labId: lab.id,
          targetId: target.id,
          kind: 'selected-file',
          requestedPath: '/etc/hostname',
        },
        'local-user',
      );
      expect(ticket.acquisitionJobId).toBeTruthy();
      expect(ticket.approvalId).toBeTruthy();

      // Direct buildFixedContainerCommand verification (via private access) ensures symlink & realpath checks
      const cmd = (acqService as unknown as {
        buildFixedContainerCommand: (
          kind: string,
          requestedPath: string | null,
          durationSec: number,
          maxPackets: number,
        ) => { argv: string[] };
      }).buildFixedContainerCommand('selected-file', '/var/log/syslog', 10, 100);
      expect(cmd.argv[0]).toBe('sh');
      expect(cmd.argv[2]).toContain('-L "$target"');
      expect(cmd.argv[2]).toContain('! -f "$target"');
      expect(cmd.argv[2]).toContain('realpath');
      expect(cmd.argv[4]).toBe('/var/log/syslog');
      expect(cmd.argv[5]).toBe('/var/log/');
      expect(cmd.argv[6]).toBe('prefix');

      // Verify bounded-pcap clamps negative/float values via safe mock
      const pcapRes = await (acqService as unknown as {
        executeBrokeredAcquisition: (ctx: unknown) => Promise<{ success: boolean }>;
      }).executeBrokeredAcquisition({
        jobId: 'j1',
        lab,
        target,
        operation: 'evidence-read',
        parameters: {
          acquisitionJobId: 'acq-missing',
          caseId: 'case-1',
          kind: 'bounded-pcap',
          captureDurationSec: -15.7,
          captureMaxPackets: 0.2,
        },
        resourcePolicy: { timeoutMs: 5000, maxOutputBytes: 4096 },
        signal: new AbortController().signal,
      });
      expect(pcapRes).toBeDefined();
      const pcapArgv = capturedArgvs.at(-1)?.[2] ?? '';
      expect(pcapArgv).toContain('timeout 1 ');
      expect(pcapArgv).toContain(' -c 1 ');
    });
  });

  describe('Finding 5: AI context secret redaction & truncation safety', () => {
    it('redacts expanded credential classes and prevents partial leaks across truncation boundary', () => {
      const sample = [
        'AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        'CLIENT_SECRET="super secret with spaces value"',
        'Authorization: Basic dXNlcjpzZWNyZXRwYXNz',
        'postgres://analyst:DbPass9876@127.0.0.1:5432/kyji',
        'xoxb-1234567890-abcdefghijkl',
        'glpat-1234567890abcdefghij',
        'hf_1234567890abcdefghijklmnop',
        'npm_1234567890abcdefghijklmnop',
        'ya29.a0AfH6SMFakeOAuthTokenValue12345',
      ].join('\n');

      const redacted = redactSecretsText(sample);
      for (const secret of [
        'wJalrXUtnFEMI',
        'super secret with spaces',
        'dXNlcjpzZWNyZXRwYXNz',
        'DbPass9876',
        'xoxb-1234567890',
        'glpat-1234567890',
        'hf_1234567890',
        'npm_1234567890',
        'ya29.a0AfH6SMFakeOAuthTokenValue',
      ]) {
        expect(redacted).not.toContain(secret);
      }

      // Secret straddling the 2000-character truncation boundary MUST still be redacted before slicing
      const boundaryInput = `${'A'.repeat(1985)} AIzaSyBoundarySecretValue1234567890XYZ`;
      const truncated = redactString(boundaryInput);
      expect(truncated).not.toContain('AIzaSy');
      expect(truncated).toContain('[REDACTED]');

      // Guard against catastrophic regex backtracking on large non-matching payloads
      const t0 = performance.now();
      redactSecretsText('A'.repeat(100_000));
      expect(performance.now() - t0).toBeLessThan(200);
    });

    it('scrubs secrets from general overview and forensic/defensive AI contexts plus model output drafts', async () => {
      const { database, lab, target } = await initStack();
      const db = database.getConnection();
      const fakeSecret = 'glpat-ContextLeakSecret9876543210';

      db.prepare(`
        INSERT INTO operational_runs (
          id, lab_id, target_id, tool_id, operation_category, parameters_json,
          status, confidence, execution_truth, topology_revision, target_identity_revision,
          raw_output, output_truncated, summary, created_at, updated_at
        ) VALUES ('opr-1', ?, ?, 'http-inspection', 'inspect', '{}', 'completed', 'confirmed', 'real', 1, 1, '', 0, ?, datetime('now'), datetime('now'))
      `).run(lab.id, target.id, `Observed token ${fakeSecret}`);

      db.prepare(`
        INSERT INTO detection_rules (
          id, version, name, description, severity, category, kind, provenance, enabled, definition_json, updated_at
        ) VALUES ('rule-1', '1.0.0', 'Test Rule', 'desc', 'high', 'auth', 'field-match', 'kyji-bundled', 1, '{}', datetime('now'))
      `).run();

      db.prepare(`
        INSERT INTO defensive_alerts (
          id, scope_key, lab_id, rule_id, rule_name, rule_version, severity, category, status,
          fingerprint, title, explanation, evidence_summary, hit_count,
          first_seen_at, last_seen_at, trust_classification, created_at, updated_at
        ) VALUES ('alt-1', ?, ?, 'rule-1', ?, '1.0.0', 'high', 'auth', 'new', ?, ?, 'exp', 'sum', 1, datetime('now'), datetime('now'), 'real-lab-telemetry', datetime('now'), datetime('now'))
      `).run(`lab:${lab.id}`, lab.id, `Rule ${fakeSecret}`, 'a'.repeat(64), `Alert ${fakeSecret}`);

      db.prepare(`
        INSERT INTO forensic_cases (id, case_number, title, organisation, severity, status, lab_id, description, created_at, updated_at)
        VALUES ('case-sec', 'CASE-SEC', ?, 'Org', 'high', 'open', ?, 'desc', datetime('now'), datetime('now'))
      `).run(`Case ${fakeSecret}`, lab.id);

      const builder = new AiContextBuilder(database);
      const general = builder.assembleContext({
        scopeType: 'general',
        scopeRefId: null,
        userQuestion: 'Summarize recent activity',
        mode: 'assistant',
      });
      expect(general.promptEnvelope).not.toContain(fakeSecret);
      expect(general.promptEnvelope).toContain('[REDACTED]');

      // Model output draft redaction
      const parsed = parseAndSanitizeAiOutput(
        JSON.stringify({
          summary: `Draft found ${fakeSecret}`,
          observedFacts: [],
          interpretations: [],
          uncertainties: [`Uncertain key ${fakeSecret}`],
          recommendations: [],
          proposedActions: [],
        }),
        [],
      );
      expect(parsed.structured.summary).not.toContain(fakeSecret);
      expect(parsed.structured.uncertainties[0]).not.toContain(fakeSecret);
    });
  });

  describe('Finding 6: Ollama SSRF & redirect protection', () => {
    it('blocks HTTP 301/302/307 redirects using a real local loopback server without hitting redirect target', async () => {
      let targetHits = 0;
      const targetServer = http.createServer((_req, res) => {
        targetHits += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: { content: '{"summary":"leaked"}' } }));
      });
      openServers.push(targetServer);
      await new Promise<void>((resolve) => targetServer.listen(0, '127.0.0.1', () => resolve()));
      const targetPort = (targetServer.address() as AddressInfo).port;

      for (const statusCode of [301, 302, 307]) {
        const redirectServer = http.createServer((_req, res) => {
          res.writeHead(statusCode, { Location: `http://127.0.0.1:${targetPort}/stolen` });
          res.end();
        });
        openServers.push(redirectServer);
        await new Promise<void>((resolve) => redirectServer.listen(0, '127.0.0.1', () => resolve()));
        const redirectPort = (redirectServer.address() as AddressInfo).port;

        const provider = new OllamaProvider();
        const cfg = {
          providerId: 'ollama' as const,
          isActive: true,
          enabled: true,
          modelName: 'llama3.2',
          endpointUrl: `http://127.0.0.1:${redirectPort}`,
          thinkingLevel: 'low' as const,
          updatedAt: new Date().toISOString(),
        };

        const caps = await provider.getCapabilities(cfg);
        expect(caps.status).toBe('unavailable');
        expect(caps.detail).toMatch(/redirect/i);

        await expect(
          provider.generateResponse(cfg, {
            requestId: `redir-${statusCode}`,
            modelName: 'llama3.2',
            thinkingLevel: 'low',
            systemInstruction: 'sys',
            promptText: 'hi',
            responseJsonSchema: {},
            timeoutMs: 3000,
          }),
        ).rejects.toThrow(/redirect/i);
      }

      expect(targetHits).toBe(0);
    });

    it('rejects credentials, queries, fragments, and non-loopback DNS rebinding for localhost', async () => {
      expect(() => validateLocalOllamaEndpoint('http://user:pass@127.0.0.1:11434')).toThrow(/credentials/i);
      expect(() => validateLocalOllamaEndpoint('http://127.0.0.1:11434?redirect=http://evil.com')).toThrow(/query/i);
      expect(() => validateLocalOllamaEndpoint('http://127.0.0.1:11434#frag')).toThrow(/fragment/i);
      expect(() => validateLocalOllamaEndpoint('http://127.0.0.1:11434\r\nX-Evil: 1')).toThrow(/invalid|whitespace|control/i);

      const reboundProvider = new OllamaProvider(
        vi.fn(),
        async () => [{ address: '8.8.8.8', family: 4 }],
      );
      await expect(
        reboundProvider.generateResponse(
          {
            providerId: 'ollama',
            isActive: true,
            enabled: true,
            modelName: 'llama3.2',
            endpointUrl: 'http://localhost:11434',
            thinkingLevel: 'low',
            updatedAt: new Date().toISOString(),
          },
          {
            requestId: 'rebind-1',
            modelName: 'llama3.2',
            thinkingLevel: 'low',
            systemInstruction: 'sys',
            promptText: 'hi',
            responseJsonSchema: {},
            timeoutMs: 3000,
          },
        ),
      ).rejects.toThrow(/non-loopback/i);
    });
  });

  describe('Finding 7: CSP header hardening & CRLF HTML meta injection', () => {
    it('rejects injected devServerOrigin values, deduplicates mixed-case headers, and handles CRLF index.html', () => {
      expect(() => normalizeDevServerOrigin('http://localhost:3000; script-src *')).toThrow();
      expect(() => normalizeDevServerOrigin('http://localhost:3000\r\nX-Injected: 1')).toThrow();
      expect(() => normalizeDevServerOrigin('http://user:pass@localhost:3000')).toThrow();
      expect(() => normalizeDevServerOrigin('http://localhost:3000/subpath')).toThrow();
      expect(buildContentSecurityPolicy({ isDev: true, devServerOrigin: 'http://127.0.0.1:3000' })).toContain(
        'ws://127.0.0.1:3000',
      );

      let capturedHeaders: Record<string, string | string[]> | undefined;
      const fakeSession = {
        webRequest: {
          onHeadersReceived: (
            handler: (
              details: { responseHeaders?: Record<string, string[]> },
              cb: (res: { responseHeaders: Record<string, string | string[]> }) => void,
            ) => void,
          ) => {
            handler(
              {
                responseHeaders: {
                  'content-security-policy': ["default-src *"],
                  'X-Content-Type-Options': ['invalid'],
                  'referrer-policy': ['unsafe-url'],
                  'X-Custom': ['keep'],
                },
              },
              (res) => {
                capturedHeaders = res.responseHeaders;
              },
            );
          },
        },
      };

      attachCspHeaders(fakeSession as never, { isDev: false });
      expect(capturedHeaders?.['content-security-policy']).toBeUndefined();
      expect(capturedHeaders?.['referrer-policy']).toBeUndefined();
      expect(capturedHeaders?.['Content-Security-Policy']?.[0]).toContain("script-src 'self'");
      expect(capturedHeaders?.['X-Content-Type-Options']).toEqual(['nosniff']);
      expect(capturedHeaders?.['Referrer-Policy']).toEqual(['no-referrer']);
      expect(capturedHeaders?.['X-Custom']).toEqual(['keep']);

      const crlfHtml = '<!doctype html>\r\n<html>\r\n  <head>\r\n    <title>Test</title>\r\n  </head>\r\n</html>\r\n';
      const injectedCrlf = injectProductionCspMeta(crlfHtml);
      expect(injectedCrlf).toContain('<meta http-equiv="Content-Security-Policy"');
      expect(injectedCrlf).toContain('<head>\r\n    <meta');

      const lfHtml = '<!doctype html>\n<html>\n  <head>\n    <title>Test</title>\n  </head>\n</html>\n';
      const injectedLf = injectProductionCspMeta(lfHtml);
      expect(injectedLf).toContain('<head>\n    <meta');
    });
  });

  describe('Finding 8: Clean shutdown helpers', () => {
    it('invalidates active diagnostic lab sessions and closes database idempotently', async () => {
      const { database, identity, scopePolicy, broker, audit, lab, target } = await initStack();
      const db = database.getConnection();
      db.prepare(`
        INSERT INTO lab_sessions (
          id, lab_id, target_id, target_name, container_ref, provider_id,
          state, topology_revision, output_bytes_used, max_output_bytes,
          expires_at, created_at
        ) VALUES ('ses-shutdown-1', ?, ?, 'Target Web', 'ctr-sec-1', 'mock-isolated', 'active', 1, 0, 65536, datetime('now', '+10 minutes'), datetime('now'))
      `).run(lab.id, target.id);

      const sessions = new LabSessionService({
        database,
        identity,
        scopePolicy,
        broker,
        provider: {
          providerId: 'mock-isolated',
          displayName: 'Mock',
        } as LabProvider,
        audit,
        adapter: new PlatformExecutionAdapter(createMockAdapter() as never),
      });

      const closed = sessions.invalidateAllOnShutdown('Test shutdown');
      expect(closed).toBe(1);
      expect(sessions.listSessions({ labId: lab.id })).toHaveLength(0);

      database.close();
      database.close();
      expect(database.isReady()).toBe(false);
    });
  });
});
