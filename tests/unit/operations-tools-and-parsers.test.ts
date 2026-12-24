import { createHash } from 'node:crypto';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { OperationEvidenceStore, MAX_EVIDENCE_BYTES } from '@electron/operations/evidence-store';
import {
  evaluateWebSecurityChecks,
  isRedirectUrlInScope,
  parseDnsInspectionOutput,
  parseHttpResponseBlock,
  parseNetworkDiscoveryOutput,
  parseServiceEnumerationOutput,
} from '@electron/operations/result-parsers';
import { ToolRegistry } from '@electron/operations/tool-registry';
import { buildToolInvocation, enumerateBoundedSubnetIps } from '@electron/operations/tool-runners';
import { DatabaseService } from '@electron/services/database.service';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 5 operational tool registry, builders, parsers & evidence store', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  it('registers all 5 bounded tools and rejects invalid or extra parameters', () => {
    const registry = new ToolRegistry();
    const defs = registry.listPublicDefinitions();
    expect(defs.map((d) => d.id).sort()).toEqual([
      'dns-inspection',
      'http-inspection',
      'network-discovery',
      'service-enumeration',
      'web-security-check',
    ]);

    expect(registry.hasTool('network-discovery')).toBe(true);
    expect(registry.hasTool('shell-exec')).toBe(false);

    expect(registry.validateParameters('http-inspection', { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 }).ok).toBe(true);
    expect(registry.validateParameters('http-inspection', { scheme: 'http', port: 80, path: '/', method: 'DELETE', maxResponseBytes: 4096 }).ok).toBe(false);
    expect(registry.validateParameters('network-discovery', { maxHosts: 999, probeTimeoutMs: 1000 }).ok).toBe(false);
    expect(registry.validateParameters('service-enumeration', { ports: [80], connectTimeoutMs: 1000, grabBanner: false, extra: 'nope' }).ok).toBe(false);
  });

  it('enumerates strictly bounded private IPv4 lab subnets and blocks public or oversized CIDRs', () => {
    const ips = enumerateBoundedSubnetIps('10.50.0.0/24', 5);
    expect(ips).toEqual(['10.50.0.1', '10.50.0.2', '10.50.0.3', '10.50.0.4', '10.50.0.5']);

    const capped = enumerateBoundedSubnetIps('10.50.0.0/24', 100);
    expect(capped).toHaveLength(32);

    expect(() => enumerateBoundedSubnetIps('10.50.0.0/16', 4)).toThrow(/capped at \/24/i);
    expect(() => enumerateBoundedSubnetIps('8.8.8.0/24', 4)).not.toThrow();
    expect(enumerateBoundedSubnetIps('8.8.8.0/24', 4)).toEqual([]);
  });

  it('constructs injection-safe shell:false argv arrays and rejects metacharacters and out-of-scope targets', () => {
    const inv = buildToolInvocation({
      toolId: 'network-discovery',
      params: { subnetCidr: '10.50.0.0/24', maxHosts: 3, probeTimeoutMs: 1000 },
      targetIp: '10.50.0.10',
      targetHostname: null,
      labSubnetCidr: '10.50.0.0/24',
      allowedCidrs: ['10.50.0.0/24'],
      allowedHostnames: [],
      allowedPorts: [80, 443],
    });
    expect(inv.argv[0]).toBe('sh');
    expect(inv.argv[1]).toBe('-c');
    expect(inv.argv[3]).toBe('kyji-discovery');
    expect(inv.argv.slice(4)).toEqual(['10.50.0.1', '10.50.0.2', '10.50.0.3']);
    // User-derived IP list is passed as positional argv, never interpolated into script text.
    expect(inv.argv[2]).not.toContain('10.50.0.1');

    // Public IP blocked
    expect(() =>
      buildToolInvocation({
        toolId: 'http-inspection',
        params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
        targetIp: '8.8.8.8',
        targetHostname: null,
        labSubnetCidr: '10.50.0.0/24',
        allowedCidrs: ['10.50.0.0/24'],
        allowedHostnames: [],
        allowedPorts: [80],
      }),
    ).toThrow(/Public IP/i);

    // Out-of-scope port blocked
    expect(() =>
      buildToolInvocation({
        toolId: 'service-enumeration',
        params: { ports: [22, 80], connectTimeoutMs: 1000, grabBanner: false },
        targetIp: '10.50.0.10',
        targetHostname: null,
        labSubnetCidr: '10.50.0.0/24',
        allowedCidrs: ['10.50.0.0/24'],
        allowedHostnames: [],
        allowedPorts: [80],
      }),
    ).toThrow(/not in the lab scope allowlist/i);

    // Shell metacharacter rejected in path and DNS queryName
    expect(() =>
      buildToolInvocation({
        toolId: 'http-inspection',
        params: { scheme: 'http', port: 80, path: '/index;whoami', method: 'GET', maxResponseBytes: 4096 },
        targetIp: '10.50.0.10',
        targetHostname: null,
        labSubnetCidr: '10.50.0.0/24',
        allowedCidrs: ['10.50.0.0/24'],
        allowedHostnames: [],
        allowedPorts: [80],
      }),
    ).toThrow(/metacharacter/i);

    expect(() =>
      buildToolInvocation({
        toolId: 'dns-inspection',
        params: { queryName: 'target.local$(id)', recordType: 'A', resolverPort: 53 },
        targetIp: '10.50.0.10',
        targetHostname: null,
        labSubnetCidr: '10.50.0.0/24',
        allowedCidrs: ['10.50.0.0/24'],
        allowedHostnames: [],
        allowedPorts: [53],
      }),
    ).toThrow(/metacharacter/i);

    // HTTP invocation deliberately omits -L so out-of-scope redirects cannot be followed
    const httpInv = buildToolInvocation({
      toolId: 'http-inspection',
      params: { scheme: 'http', port: 80, path: '/', method: 'HEAD', maxResponseBytes: 4096 },
      targetIp: '10.50.0.10',
      targetHostname: null,
      labSubnetCidr: '10.50.0.0/24',
      allowedCidrs: ['10.50.0.0/24'],
      allowedHostnames: [],
      allowedPorts: [80],
    });
    expect(httpInv.argv[0]).toBe('curl');
    expect(httpInv.argv).not.toContain('-L');
    expect(httpInv.argv).toContain('-I');
  });

  it('parses network discovery and service enumeration outputs with honest confidence', () => {
    const disc = parseNetworkDiscoveryOutput(
      'HOST|10.50.0.1|up|1.2|icmp\nHOST|10.50.0.2|no-response||icmp\nNOISE LINE\nHOST|bad-ip|up||icmp\n',
      '10.50.0.0/24',
    );
    expect(disc.confidence).toBe('confirmed');
    expect(disc.structured.kind).toBe('network-discovery');
    if (disc.structured.kind === 'network-discovery') {
      expect(disc.structured.hosts).toHaveLength(2);
      expect(disc.structured.hosts[0]?.reachable).toBe(true);
      expect(disc.structured.hosts[0]?.probeOutcome).toBe('icmp-response-received');
      expect(disc.structured.hosts[1]?.reachable).toBe(false);
      expect(disc.structured.hosts[1]?.probeOutcome).toBe('no-icmp-response');
    }

    const pingMissing = parseNetworkDiscoveryOutput('PROBE_TOOL_MISSING|ping\n', '10.50.0.0/24');
    expect(pingMissing.confidence).toBe('unavailable');
    expect(pingMissing.missingDependency).toBe('ping');

    const emptyDisc = parseNetworkDiscoveryOutput('no output', '10.50.0.0/24');
    expect(emptyDisc.confidence).toBe('inconclusive');

    const svc = parseServiceEnumerationOutput(
      'SVC|80|open|http|nginx/1.27 apiKey=SECRET_TOKEN_XYZ\nSVC|443|closed||\nSVC|99999|open||\n',
      '10.50.0.10',
      [80, 443],
    );
    expect(svc.confidence).toBe('confirmed');
    if (svc.structured.kind === 'service-enumeration') {
      expect(svc.structured.services).toHaveLength(2);
      expect(svc.structured.services[0]?.state).toBe('open');
      expect(svc.structured.services[0]?.banner).not.toContain('SECRET_TOKEN_XYZ');
    }

    const ncMissing = parseServiceEnumerationOutput('SVC|80|unknown|nc-missing|\n', '10.50.0.10', [80]);
    expect(ncMissing.confidence).toBe('unavailable');
    expect(ncMissing.missingDependency).toBe('nc');
  });

  it('parses HTTP responses and flags out-of-scope redirects without following them', () => {
    expect(
      isRedirectUrlInScope('http://10.50.0.11:80/next', ['10.50.0.0/24'], [], [80], 'http://10.50.0.10:80/'),
    ).toBe(true);
    expect(
      isRedirectUrlInScope('https://evil.example.com/login', ['10.50.0.0/24'], [], [80, 443], 'http://10.50.0.10:80/'),
    ).toBe(false);
    expect(
      isRedirectUrlInScope('http://10.50.0.10:8080/admin', ['10.50.0.0/24'], [], [80], 'http://10.50.0.10:80/'),
    ).toBe(false);
    expect(
      isRedirectUrlInScope('javascript:alert(1)', ['10.50.0.0/24'], [], [80], 'http://10.50.0.10:80/'),
    ).toBe(false);

    const parsed = parseHttpResponseBlock(
      [
        'HTTP/1.1 302 Found',
        'Location: https://external.example.com/callback',
        'X-Content-Type-Options: nosniff',
        'Authorization: Bearer sk_live_should_redact',
        '',
        'Redirecting...',
      ].join('\r\n'),
      {
        url: 'http://10.50.0.10:80/',
        method: 'GET',
        allowedCidrs: ['10.50.0.0/24'],
        allowedHostnames: [],
        allowedPorts: [80],
      },
    );

    expect(parsed.confidence).toBe('confirmed');
    if (parsed.structured.kind === 'http-inspection') {
      expect(parsed.structured.statusCode).toBe(302);
      expect(parsed.structured.tlsStatus).toBe('not-applicable-http');
      expect(parsed.structured.tlsProtocol).toBeNull();
      expect(parsed.structured.redirectBlockedOutOfScope).toBe(true);
      expect(parsed.structured.securityHeadersPresent).toContain('x-content-type-options');
      expect(parsed.structured.securityHeadersMissing).toContain('content-security-policy');
      const authHeader = parsed.structured.headers.find((h) => h.name === 'authorization');
      expect(authHeader?.value).not.toContain('sk_live_should_redact');
    }

    const httpsVerbose = parseHttpResponseBlock(
      [
        'HTTP/1.1 200 OK',
        'Strict-Transport-Security: max-age=31536000',
        '',
        'ok',
      ].join('\r\n'),
      {
        url: 'https://10.50.0.10:443/',
        method: 'GET',
        scheme: 'https',
        stderr: [
          '* Connected to 10.50.0.10 (10.50.0.10) port 443',
          '* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384',
        ].join('\n'),
        allowedCidrs: ['10.50.0.0/24'],
        allowedHostnames: [],
        allowedPorts: [443],
      },
    );
    expect(httpsVerbose.confidence).toBe('confirmed');
    if (httpsVerbose.structured.kind === 'http-inspection') {
      expect(httpsVerbose.structured.statusCode).toBe(200);
      expect(httpsVerbose.structured.tlsStatus).toBe('protocol-identified');
      expect(httpsVerbose.structured.tlsProtocol).toBe('TLSv1.3');
    }
  });

  it('parses DNS inspection outputs and distinguishes confirmed, unavailable, and inconclusive states', () => {
    const resolved = parseDnsInspectionOutput('DNS|app.lab.local|A|10.50.0.10|300\n', {
      resolver: '10.50.0.2:53',
      queryName: 'app.lab.local',
      recordType: 'A',
    });
    expect(resolved.confidence).toBe('confirmed');
    if (resolved.structured.kind === 'dns-inspection') {
      expect(resolved.structured.status).toBe('resolved');
      expect(resolved.structured.answers[0]?.value).toBe('10.50.0.10');
    }

    const nx = parseDnsInspectionOutput('server can\'t find nope.lab: NXDOMAIN', {
      resolver: '10.50.0.2:53',
      queryName: 'nope.lab',
      recordType: 'A',
    });
    expect(nx.confidence).toBe('confirmed');
    if (nx.structured.kind === 'dns-inspection') {
      expect(nx.structured.status).toBe('nxdomain');
    }

    const down = parseDnsInspectionOutput(';; connection refused; no servers could be reached', {
      resolver: '10.50.0.2:53',
      queryName: 'app.lab.local',
      recordType: 'A',
    });
    expect(down.confidence).toBe('unavailable');
  });

  it('evaluates safe web security checks distinguishing confirmed vs potential vs inconclusive', () => {
    const findings = evaluateWebSecurityChecks(
      [
        'HTTP/1.1 200 OK',
        'Server: nginx/1.27.0',
        'Set-Cookie: sid=abc123; Path=/',
        '',
        '',
      ].join('\r\n'),
      {
        url: 'http://10.50.0.10:80/',
        scheme: 'http',
        checkHeaders: true,
        checkCookies: true,
        checkTlsMetadata: true,
        allowedCidrs: ['10.50.0.0/24'],
        allowedHostnames: [],
        allowedPorts: [80],
      },
    );
    expect(findings.confidence).toBe('confirmed');
    if (findings.structured.kind === 'web-security-check') {
      expect(findings.structured.findings.some((f) => f.id === 'missing-csp' && f.confidence === 'confirmed')).toBe(true);
      expect(findings.structured.findings.some((f) => f.id === 'missing-xfo' && f.confidence === 'potential')).toBe(true);
      expect(findings.structured.findings.some((f) => f.id === 'server-version-banner' && f.confidence === 'potential')).toBe(true);
      expect(findings.structured.findings.some((f) => f.id === 'cleartext-http' && f.confidence === 'confirmed')).toBe(true);
      expect(findings.structured.findings.some((f) => f.title.includes('HttpOnly'))).toBe(true);
      expect(findings.structured.findings.some((f) => f.title.includes('SameSite'))).toBe(true);
    }

    const inconclusive = evaluateWebSecurityChecks('garbage response', {
      url: 'http://10.50.0.10:80/',
      scheme: 'http',
      checkHeaders: true,
      checkCookies: true,
      checkTlsMetadata: true,
      allowedCidrs: ['10.50.0.0/24'],
      allowedHostnames: [],
      allowedPorts: [80],
    });
    expect(inconclusive.confidence).toBe('inconclusive');
  });

  it('persists redacted, size-bounded, SHA-256 hashed evidence strictly tagged as tool-observation', async () => {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const db = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'ev.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
    });
    openDbs.push(db);
    await db.initialize();

    const conn = db.getConnection();
    const now = new Date().toISOString();
    conn.prepare(`
      INSERT INTO labs (id, name, provider_id, lifecycle_state, topology_revision, owner, provenance, created_at, updated_at)
      VALUES ('lab_ev', 'Ev Lab', 'docker', 'running', 1, 'local-user', 'user-created', ?, ?)
    `).run(now, now);
    conn.prepare(`
      INSERT INTO targets (id, lab_id, name, target_type, lifecycle_state, allowed_ports_json, identity_revision, created_at, updated_at)
      VALUES ('tgt_ev', 'lab_ev', 'node-1', 'container', 'ready', '[80]', 1, ?, ?)
    `).run(now, now);
    conn.prepare(`
      INSERT INTO operational_runs (
        id, lab_id, target_id, tool_id, operation_category, parameters_json, status,
        confidence, execution_truth, topology_revision, target_identity_revision,
        raw_output, output_truncated, created_at, updated_at
      ) VALUES ('opr_ev', 'lab_ev', 'tgt_ev', 'http-inspection', 'web-assessment', '{}', 'completed', 'confirmed', 'simulated', 1, 1, '', 0, ?, ?)
    `).run(now, now);

    const store = new OperationEvidenceStore(db);
    const secretRecord = store.record({
      runId: 'opr_ev',
      labId: 'lab_ev',
      targetId: 'tgt_ev',
      toolId: 'http-inspection',
      evidenceType: 'http-inspection-result',
      confidence: 'confirmed',
      summary: 'Test authorization: Bearer my-super-secret-jwt-token',
      payload: { token: 'api_key=MY_SECRET_123456789', note: 'hello' },
    });

    expect(secretRecord.trustClass).toBe('tool-observation');
    expect(secretRecord.redacted).toBe(true);
    expect(secretRecord.payloadJson).not.toContain('MY_SECRET_123456789');
    expect(secretRecord.summary).not.toContain('my-super-secret-jwt-token');
    expect(secretRecord.contentHash).toBe(
      createHash('sha256').update(secretRecord.payloadJson, 'utf8').digest('hex'),
    );

    const oversized = store.record({
      runId: 'opr_ev',
      labId: 'lab_ev',
      targetId: 'tgt_ev',
      toolId: 'http-inspection',
      evidenceType: 'http-inspection-result',
      confidence: 'confirmed',
      summary: 'Huge output',
      payload: { blob: 'A'.repeat(MAX_EVIDENCE_BYTES + 10_000) },
    });
    expect(oversized.truncated).toBe(true);
    expect(oversized.sizeBytes).toBeLessThanOrEqual(MAX_EVIDENCE_BYTES);
    expect(store.list({ runId: 'opr_ev' })).toHaveLength(2);
  });
});
