import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { promisify } from 'node:util';
import type {
  VmProviderCapabilities,
  VmProviderStatus,
} from '@shared/contracts/environments';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';

const execFileAsync = promisify(execFile);

export interface VmReadResult {
  readonly ok: boolean;
  readonly stdout: string;
  readonly stderr: string;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export type VmExecFn = (
  executable: string,
  args: readonly string[],
  timeoutMs: number,
) => Promise<VmReadResult>;

/**
 * Strictly read-only, fixed-path, `shell: false` execFile runner for optional VM provider detection.
 * Never accepts renderer-supplied commands, never mutates VMs, never installs hypervisors.
 */
const defaultVmExec: VmExecFn = async (executable, args, timeoutMs) => {
  try {
    const res = await execFileAsync(executable, [...args], {
      shell: false,
      windowsHide: true,
      timeout: Math.min(Math.max(timeoutMs, 1000), 8000),
      maxBuffer: 128 * 1024,
      env:
        process.platform === 'win32'
          ? {
              SYSTEMROOT: process.env['SYSTEMROOT'] ?? 'C:\\Windows',
              WINDIR: process.env['WINDIR'] ?? 'C:\\Windows',
              PATH: process.env['PATH'] ?? '',
            }
          : { PATH: process.env['PATH'] ?? '' },
    });
    return { ok: true, stdout: res.stdout, stderr: res.stderr };
  } catch (err) {
    const e = err as NodeJS.ErrnoException & { stdout?: string; stderr?: string };
    return {
      ok: false,
      stdout: typeof e.stdout === 'string' ? e.stdout : '',
      stderr: typeof e.stderr === 'string' ? e.stderr : '',
      errorCode: e.code,
      errorMessage: redactString(e.message ?? 'VM provider query failed.').slice(0, 240),
    };
  }
};

export interface VirtualMachineProvider {
  readonly providerId: string;
  readonly providerKind: 'hyper-v' | 'virtualbox';
  readonly displayName: string;
  readonly optional: true;
  inspectStatus(): Promise<VmProviderStatus>;
}

const READONLY_UNSUPPORTED_CAPS: VmProviderCapabilities = {
  providerDetection: 'enforced',
  versionInspection: 'unsupported',
  vmListing: 'unsupported',
  networkInspection: 'unsupported',
  lifecycleControl: 'unsupported',
  ownershipVerification: 'unsupported',
  nestedVirtualization: 'unknown',
  autoInstall: false,
  autoDownloadImages: false,
};

/**
 * Optional Hyper-V provider adapter (Windows-first, read-only detection/listing).
 *
 * Security invariants:
 * - Zero auto-enable/auto-install of Windows Hyper-V features.
 * - Zero VM creation, disk downloads, or destructive lifecycle actions in Phase 7.
 * - Fixed executable path + `shell: false` + static PowerShell read-only cmdlets only.
 */
export class HyperVProvider implements VirtualMachineProvider {
  readonly providerId = 'hyper-v';
  readonly providerKind = 'hyper-v' as const;
  readonly displayName = 'Microsoft Hyper-V (Optional)';
  readonly optional = true as const;

  private readonly platform: NodeJS.Platform;
  private readonly exec: VmExecFn;

  constructor(options?: { platform?: NodeJS.Platform; exec?: VmExecFn }) {
    this.platform = options?.platform ?? process.platform;
    this.exec = options?.exec ?? defaultVmExec;
  }

  async inspectStatus(): Promise<VmProviderStatus> {
    const checkedAt = new Date().toISOString();

    if (this.platform !== 'win32') {
      return {
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        optional: true,
        availability: 'unsupported',
        version: null,
        platformSupported: false,
        capabilities: READONLY_UNSUPPORTED_CAPS,
        registeredVmCount: 0,
        message: `Hyper-V is only supported on Windows hosts (current platform: ${this.platform}).`,
        guidance:
          'Docker isolated Linux environments remain fully available without Hyper-V.',
        checkedAt,
      };
    }

    const psExe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
    if (!existsSync(psExe) && this.exec === defaultVmExec) {
      return {
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        optional: true,
        availability: 'unavailable',
        version: null,
        platformSupported: true,
        capabilities: READONLY_UNSUPPORTED_CAPS,
        registeredVmCount: 0,
        message: 'Windows PowerShell binary was not found at the fixed system path.',
        guidance: 'Hyper-V integration is optional and can remain disabled.',
        checkedAt,
      };
    }

    const check = await this.exec(
      psExe,
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Get-Module -ListAvailable -Name Hyper-V | Select-Object -First 1 -ExpandProperty Version | ForEach-Object { $_.ToString() }',
      ],
      6000,
    );

    if (!check.ok || !check.stdout.trim()) {
      return {
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        optional: true,
        availability: 'unavailable',
        version: null,
        platformSupported: true,
        capabilities: {
          ...READONLY_UNSUPPORTED_CAPS,
          versionInspection: 'supported-not-configured',
        },
        registeredVmCount: 0,
        message: check.ok
          ? 'Hyper-V PowerShell module is not enabled on this Windows host.'
          : check.errorMessage ?? 'Unable to query Hyper-V status.',
        guidance:
          'KYJI CYBERLAB never enables Hyper-V automatically. Enable it manually only if you need future Windows VM labs.',
        checkedAt,
      };
    }

    const version = check.stdout.trim().split('\n')[0]!.slice(0, 64);
    const listRes = await this.exec(
      psExe,
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        '@(Get-VM -ErrorAction Stop | Select-Object -ExpandProperty Id).Count',
      ],
      6000,
    );

    const vmCount = listRes.ok ? Number.parseInt(listRes.stdout.trim(), 10) : NaN;
    const canList = listRes.ok && Number.isInteger(vmCount) && vmCount >= 0;

    return {
      providerId: this.providerId,
      providerKind: this.providerKind,
      displayName: this.displayName,
      optional: true,
      availability: canList ? 'available' : 'inaccessible',
      version,
      platformSupported: true,
      capabilities: {
        providerDetection: 'enforced',
        versionInspection: 'enforced',
        vmListing: canList ? 'enforced' : 'unsupported',
        networkInspection: 'supported-not-configured',
        lifecycleControl: 'unsupported',
        ownershipVerification: 'supported-not-configured',
        nestedVirtualization: 'unknown',
        autoInstall: false,
        autoDownloadImages: false,
      },
      registeredVmCount: canList ? vmCount : 0,
      message: canList
        ? `Hyper-V module ${version} detected (read-only inspection mode; ${vmCount} VM(s) visible).`
        : `Hyper-V module ${version} detected, but listing VMs requires Hyper-V Administrators permissions.`,
      guidance:
        'Phase 7 supports read-only Hyper-V detection and listing only. Automated VM provisioning and snapshots remain deferred.',
      checkedAt,
    };
  }
}

/**
 * Optional VirtualBox provider adapter (cross-platform, read-only detection/listing).
 *
 * Security invariants:
 * - Fixed executable paths only (`shell: false`).
 * - Zero auto-install, zero OVA/ISO downloads, zero mutating VBoxManage calls.
 */
export class VirtualBoxProvider implements VirtualMachineProvider {
  readonly providerId = 'virtualbox';
  readonly providerKind = 'virtualbox' as const;
  readonly displayName = 'Oracle VirtualBox (Optional)';
  readonly optional = true as const;

  private readonly platform: NodeJS.Platform;
  private readonly exec: VmExecFn;

  constructor(options?: { platform?: NodeJS.Platform; exec?: VmExecFn }) {
    this.platform = options?.platform ?? process.platform;
    this.exec = options?.exec ?? defaultVmExec;
  }

  private resolveExecutable(): string | null {
    const candidates =
      this.platform === 'win32'
        ? [
            'C:\\Program Files\\Oracle\\VirtualBox\\VBoxManage.exe',
            'C:\\Program Files (x86)\\Oracle\\VirtualBox\\VBoxManage.exe',
          ]
        : ['/usr/bin/VBoxManage', '/usr/local/bin/VBoxManage', '/opt/homebrew/bin/VBoxManage'];

    for (const candidate of candidates) {
      if (existsSync(candidate)) {
        return candidate;
      }
    }
    return this.exec === defaultVmExec ? null : candidates[0]!;
  }

  async inspectStatus(): Promise<VmProviderStatus> {
    const checkedAt = new Date().toISOString();
    const exe = this.resolveExecutable();

    if (!exe) {
      return {
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        optional: true,
        availability: 'unavailable',
        version: null,
        platformSupported: true,
        capabilities: READONLY_UNSUPPORTED_CAPS,
        registeredVmCount: 0,
        message: 'VirtualBox (VBoxManage) is not installed at standard locations.',
        guidance:
          'VirtualBox is strictly optional. Docker isolated Linux environments work without it, and KYJI CYBERLAB never installs hypervisors automatically.',
        checkedAt,
      };
    }

    const verRes = await this.exec(exe, ['--version'], 5000);
    if (!verRes.ok || !verRes.stdout.trim()) {
      return {
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        optional: true,
        availability: verRes.errorCode === 'ENOENT' ? 'unavailable' : 'inaccessible',
        version: null,
        platformSupported: true,
        capabilities: READONLY_UNSUPPORTED_CAPS,
        registeredVmCount: 0,
        message: verRes.errorMessage ?? 'Unable to query VirtualBox version.',
        guidance: 'Verify VirtualBox installation manually if optional VM support is desired.',
        checkedAt,
      };
    }

    const version = verRes.stdout.trim().split('\n')[0]!.slice(0, 64);
    const listRes = await this.exec(exe, ['list', 'vms'], 5000);
    const vmLines = listRes.ok
      ? listRes.stdout
          .split('\n')
          .map((l) => l.trim())
          .filter((l) => l.length > 0 && l.includes('{'))
      : [];

    return {
      providerId: this.providerId,
      providerKind: this.providerKind,
      displayName: this.displayName,
      optional: true,
      availability: listRes.ok ? 'available' : 'inaccessible',
      version,
      platformSupported: true,
      capabilities: {
        providerDetection: 'enforced',
        versionInspection: 'enforced',
        vmListing: listRes.ok ? 'enforced' : 'unsupported',
        networkInspection: 'supported-not-configured',
        lifecycleControl: 'unsupported',
        ownershipVerification: 'supported-not-configured',
        nestedVirtualization: 'unknown',
        autoInstall: false,
        autoDownloadImages: false,
      },
      registeredVmCount: vmLines.length,
      message: listRes.ok
        ? `VirtualBox ${version} detected (read-only mode; ${vmLines.length} registered VM(s) visible).`
        : `VirtualBox ${version} detected, but listing VMs failed.`,
      guidance:
        'Phase 7 supports read-only VirtualBox detection and listing only. Automated VM provisioning and disk downloads are prohibited.',
      checkedAt,
    };
  }
}

export class VmProviderRegistry {
  private readonly database: DatabaseService;
  private readonly providers: readonly VirtualMachineProvider[];

  constructor(database: DatabaseService, providers?: readonly VirtualMachineProvider[]) {
    this.database = database;
    this.providers = providers ?? [new HyperVProvider(), new VirtualBoxProvider()];
  }

  async refreshAll(): Promise<VmProviderStatus[]> {
    const db = this.database.getConnection();
    const results: VmProviderStatus[] = [];
    const upsert = db.prepare(`
      INSERT INTO vm_provider_states (
        provider_id, provider_kind, availability, version,
        capabilities_json, message, guidance, checked_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(provider_id) DO UPDATE SET
        availability = excluded.availability,
        version = excluded.version,
        capabilities_json = excluded.capabilities_json,
        message = excluded.message,
        guidance = excluded.guidance,
        checked_at = excluded.checked_at
    `);

    for (const provider of this.providers) {
      const status = await provider.inspectStatus();
      upsert.run(
        status.providerId,
        status.providerKind,
        status.availability,
        status.version,
        JSON.stringify(status.capabilities),
        status.message,
        status.guidance,
        status.checkedAt,
      );
      results.push(status);
    }

    return results;
  }

  listCached(): VmProviderStatus[] {
    const db = this.database.getConnection();
    const rows = db
      .prepare('SELECT * FROM vm_provider_states ORDER BY provider_id ASC')
      .all() as Array<{
      provider_id: string;
      provider_kind: 'docker' | 'hyper-v' | 'virtualbox';
      availability: VmProviderStatus['availability'];
      version: string | null;
      capabilities_json: string;
      message: string;
      guidance: string | null;
      checked_at: string;
    }>;

    if (rows.length === 0) {
      return this.providers.map((p) => ({
        providerId: p.providerId,
        providerKind: p.providerKind,
        displayName: p.displayName,
        optional: true,
        availability: 'unknown',
        version: null,
        platformSupported: p.providerKind !== 'hyper-v' || process.platform === 'win32',
        capabilities: READONLY_UNSUPPORTED_CAPS,
        registeredVmCount: 0,
        message: 'Optional provider has not been checked yet.',
        guidance: 'Click Refresh VM providers to run a read-only local check.',
        checkedAt: new Date(0).toISOString(),
      }));
    }

    return rows.map((row) => {
      const meta = this.providers.find((p) => p.providerId === row.provider_id);
      let capabilities: VmProviderCapabilities = READONLY_UNSUPPORTED_CAPS;
      try {
        capabilities = JSON.parse(row.capabilities_json) as VmProviderCapabilities;
      } catch {
        // Fallback to conservative unsupported caps
      }
      const countRow = db
        .prepare('SELECT COUNT(*) AS cnt FROM vm_registered_resources WHERE provider_id = ?')
        .get(row.provider_id) as { cnt: number };

      return {
        providerId: row.provider_id,
        providerKind: row.provider_kind,
        displayName: meta?.displayName ?? row.provider_id,
        optional: true,
        availability: row.availability,
        version: row.version,
        platformSupported: row.provider_kind !== 'hyper-v' || process.platform === 'win32',
        capabilities,
        registeredVmCount: countRow.cnt,
        message: row.message,
        guidance: row.guidance,
        checkedAt: row.checked_at,
      };
    });
  }
}
