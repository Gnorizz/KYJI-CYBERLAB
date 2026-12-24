import { createHash } from 'node:crypto';
import type { AiCredentialSource, AiProviderId } from '@shared/contracts/ai';
import type { SecurityAuditService } from '../execution/audit.service';
import type { DatabaseService } from '../services/database.service';
import { AiError } from './errors';

export interface SafeStorageBackend {
  isEncryptionAvailable(): boolean;
  encryptString(plaintext: string): Buffer;
  decryptString(encrypted: Buffer): string;
}

export interface AiCredentialStatus {
  readonly hasCredential: boolean;
  readonly source: AiCredentialSource;
  readonly osEncryptionAvailable: boolean;
}

const UNAVAILABLE_SAFE_STORAGE: SafeStorageBackend = {
  isEncryptionAvailable: () => false,
  encryptString: () => {
    throw new Error('OS-protected encryption is unavailable outside Electron.');
  },
  decryptString: () => {
    throw new Error('OS-protected decryption is unavailable outside Electron.');
  },
};

/**
 * Main-process-only credential boundary for AI providers.
 *
 * Security invariants:
 * - Credentials are NEVER stored in `app_settings` or `localStorage`.
 * - Credentials are NEVER returned to preload/renderer IPC callers.
 * - Credentials are NEVER logged, recorded in evidence, or exported in reports.
 * - Persistent storage fails closed unless OS-protected encryption (`safeStorage`) is active.
 */
export class AiCredentialService {
  private readonly database: DatabaseService;
  private readonly audit: SecurityAuditService;
  private readonly safeStorage: SafeStorageBackend;
  private readonly env: NodeJS.ProcessEnv;

  constructor(params: {
    database: DatabaseService;
    audit: SecurityAuditService;
    safeStorage?: SafeStorageBackend;
    env?: NodeJS.ProcessEnv;
  }) {
    this.database = params.database;
    this.audit = params.audit;
    this.safeStorage = params.safeStorage ?? UNAVAILABLE_SAFE_STORAGE;
    this.env = params.env ?? process.env;
  }

  getCredentialStatus(providerId: AiProviderId): AiCredentialStatus {
    const osEncryptionAvailable = this.safeStorage.isEncryptionAvailable();
    if (providerId === 'ollama') {
      return {
        hasCredential: false,
        source: 'none',
        osEncryptionAvailable,
      };
    }

    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT ciphertext_b64 FROM ai_provider_credentials WHERE provider_id = ?')
      .get(providerId) as { ciphertext_b64: string } | undefined;

    if (row && osEncryptionAvailable) {
      try {
        const decrypted = this.safeStorage.decryptString(Buffer.from(row.ciphertext_b64, 'base64')).trim();
        if (decrypted.length > 0) {
          return {
            hasCredential: true,
            source: 'os-vault',
            osEncryptionAvailable,
          };
        }
      } catch {
        // Fall through to environment check without leaking raw errors or values.
      }
    }

    const envKey = this.env['GEMINI_API_KEY']?.trim() ?? '';
    if (envKey.length > 0) {
      return {
        hasCredential: true,
        source: 'env',
        osEncryptionAvailable,
      };
    }

    return {
      hasCredential: false,
      source: 'none',
      osEncryptionAvailable,
    };
  }

  storeEncryptedCredential(providerId: AiProviderId, rawSecret: string, actor = 'local-user'): AiCredentialStatus {
    if (providerId !== 'gemini') {
      throw new AiError('INVALID_PAYLOAD', 'Local Ollama provider does not accept cloud API keys.');
    }
    const trimmed = rawSecret.trim();
    if (trimmed.length < 12 || trimmed.length > 512) {
      throw new AiError('INVALID_PAYLOAD', 'Credential format is invalid or empty.');
    }
    if (!this.safeStorage.isEncryptionAvailable()) {
      throw new AiError(
        'AI_CREDENTIAL_UNAVAILABLE',
        'OS-protected credential storage (safeStorage) is unavailable; plaintext fallback is prohibited.',
      );
    }

    const encrypted = this.safeStorage.encryptString(trimmed);
    const fingerprint = createHash('sha256').update(trimmed, 'utf8').digest('hex');
    const now = new Date().toISOString();

    this.database
      .getConnection()
      .prepare(
        `INSERT INTO ai_provider_credentials (
          provider_id, storage_mode, ciphertext_b64, fingerprint_sha256, updated_at
        ) VALUES (?, 'safeStorage', ?, ?, ?)
        ON CONFLICT(provider_id) DO UPDATE SET
          storage_mode = 'safeStorage',
          ciphertext_b64 = excluded.ciphertext_b64,
          fingerprint_sha256 = excluded.fingerprint_sha256,
          updated_at = excluded.updated_at`,
      )
      .run(providerId, encrypted.toString('base64'), fingerprint, now);

    this.audit.record({
      eventType: 'ai.credential_updated',
      actor,
      decision: 'allow',
      outcome: 'stored',
      message: `Stored encrypted credential for ${providerId} using OS-protected vault.`,
      metadata: {
        providerId,
        storageMode: 'safeStorage',
        fingerprintPrefix: fingerprint.slice(0, 12),
      },
    });

    return this.getCredentialStatus(providerId);
  }

  clearCredential(providerId: AiProviderId, actor = 'local-user'): AiCredentialStatus {
    this.database
      .getConnection()
      .prepare('DELETE FROM ai_provider_credentials WHERE provider_id = ?')
      .run(providerId);

    this.audit.record({
      eventType: 'ai.credential_updated',
      actor,
      decision: 'allow',
      outcome: 'cleared',
      message: `Cleared stored credential for ${providerId}.`,
      metadata: { providerId },
    });

    return this.getCredentialStatus(providerId);
  }

  /**
   * Main-process-only helper returning the secret strictly for SDK initialization.
   * Never forward return values to logs, IPC, UI, evidence, or reports.
   */
  resolveGeminiApiKey(): string | null {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT ciphertext_b64 FROM ai_provider_credentials WHERE provider_id = ?')
      .get('gemini') as { ciphertext_b64: string } | undefined;

    if (row && this.safeStorage.isEncryptionAvailable()) {
      try {
        const value = this.safeStorage.decryptString(Buffer.from(row.ciphertext_b64, 'base64')).trim();
        if (value.length > 0) return value;
      } catch {
        // Ignore corrupt/unreadable vault record and fall back to process.env if present.
      }
    }

    const envKey = this.env['GEMINI_API_KEY']?.trim() ?? '';
    return envKey.length > 0 ? envKey : null;
  }
}
