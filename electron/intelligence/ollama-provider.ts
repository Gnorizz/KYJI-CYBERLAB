import { AI_LIMITS, type AiProviderCapabilities } from '@shared/contracts/ai';
import { redactSecretsText } from '../security/redaction';
import { AiError } from './errors';
import type {
  AiProvider,
  AiProviderConfigState,
  AiProviderRawResult,
  AiProviderRequest,
  AiValidationResult,
} from './provider';

const DEFAULT_OLLAMA_ENDPOINT = 'http://127.0.0.1:11434';
const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

/**
 * Enforces SSRF protection on Ollama endpoints: only local loopback HTTP/HTTPS URLs are allowed.
 */
export function validateLocalOllamaEndpoint(rawUrl?: string | null): string {
  const candidate = (rawUrl ?? DEFAULT_OLLAMA_ENDPOINT).trim();
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new AiError('INVALID_PAYLOAD', `Invalid Ollama URL "${candidate}".`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AiError('SCOPE_VIOLATION', 'Ollama endpoint must use http: or https:.');
  }
  if (!ALLOWED_LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new AiError(
      'SCOPE_VIOLATION',
      `Ollama endpoint host "${parsed.hostname}" is rejected. Only local loopback hosts (127.0.0.1, localhost, ::1) are permitted.`,
    );
  }
  return parsed.origin;
}

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

/**
 * Optional local AI provider communicating with a user-managed Ollama daemon
 * on loopback (127.0.0.1:11434). Never blocks offline labs/forensics if absent.
 */
export class OllamaProvider implements AiProvider {
  readonly id = 'ollama' as const;
  private readonly fetchFn: FetchLike;
  private readonly activeControllers = new Map<string, AbortController>();

  constructor(fetchFn?: FetchLike) {
    this.fetchFn = fetchFn ?? fetch;
  }

  async getCapabilities(config: AiProviderConfigState): Promise<AiProviderCapabilities> {
    const endpointOrigin = validateLocalOllamaEndpoint(config.endpointUrl);
    const checkedAt = new Date().toISOString();

    if (!config.enabled) {
      return {
        providerId: 'ollama',
        displayName: 'Ollama (Optional Local Daemon)',
        kind: 'local',
        isActive: config.isActive,
        enabled: false,
        status: 'unavailable',
        selectedModel: config.modelName,
        availableModels: [],
        endpointUrl: endpointOrigin,
        thinkingLevel: config.thinkingLevel,
        credentialSource: 'none',
        osEncryptionAvailable: false,
        supportsCancellation: true,
        supportsStructuredOutput: true,
        detail: 'Local Ollama provider is disabled in configuration.',
        checkedAt,
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), AI_LIMITS.ollamaProbeTimeoutMs);
    try {
      const response = await this.fetchFn(`${endpointOrigin}/api/tags`, {
        method: 'GET',
        signal: controller.signal,
      });
      if (!response.ok) {
        return {
          providerId: 'ollama',
          displayName: 'Ollama (Optional Local Daemon)',
          kind: 'local',
          isActive: config.isActive,
          enabled: true,
          status: 'unavailable',
          selectedModel: config.modelName,
          availableModels: [],
          endpointUrl: endpointOrigin,
          thinkingLevel: config.thinkingLevel,
          credentialSource: 'none',
          osEncryptionAvailable: false,
          supportsCancellation: true,
          supportsStructuredOutput: true,
          detail: `Local Ollama daemon responded HTTP ${response.status}.`,
          checkedAt,
        };
      }

      const data = (await response.json()) as { models?: Array<{ name?: string }> };
      const models = (data.models ?? [])
        .map((m) => (typeof m.name === 'string' ? m.name.trim() : ''))
        .filter((name) => name.length > 0);

      const hasConfiguredModel =
        models.length > 0 &&
        models.some((m) => m === config.modelName || m.startsWith(`${config.modelName}:`));

      return {
        providerId: 'ollama',
        displayName: 'Ollama (Optional Local Daemon)',
        kind: 'local',
        isActive: config.isActive,
        enabled: true,
        status: models.length > 0 ? 'ready' : 'unconfigured',
        selectedModel: config.modelName,
        availableModels: models,
        endpointUrl: endpointOrigin,
        thinkingLevel: config.thinkingLevel,
        credentialSource: 'none',
        osEncryptionAvailable: false,
        supportsCancellation: true,
        supportsStructuredOutput: true,
        detail:
          models.length === 0
            ? `Ollama is reachable at ${endpointOrigin}, but no local models are pulled yet.`
            : hasConfiguredModel
              ? `Ollama ready at ${endpointOrigin} (${models.length} local model(s) detected).`
              : `Ollama reachable at ${endpointOrigin}; selected model "${config.modelName}" not in ${models.length} pulled model(s).`,
        checkedAt,
      };
    } catch {
      return {
        providerId: 'ollama',
        displayName: 'Ollama (Optional Local Daemon)',
        kind: 'local',
        isActive: config.isActive,
        enabled: true,
        status: 'unavailable',
        selectedModel: config.modelName,
        availableModels: [],
        endpointUrl: endpointOrigin,
        thinkingLevel: config.thinkingLevel,
        credentialSource: 'none',
        osEncryptionAvailable: false,
        supportsCancellation: true,
        supportsStructuredOutput: true,
        detail: `Optional local Ollama daemon was not reachable at ${endpointOrigin}. Other KYJI workspaces continue normally.`,
        checkedAt,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async validateConfiguration(config: AiProviderConfigState): Promise<AiValidationResult> {
    const caps = await this.getCapabilities(config);
    return {
      providerId: 'ollama',
      valid: caps.status === 'ready',
      status: caps.status,
      detail: caps.detail,
      checkedAt: caps.checkedAt,
    };
  }

  cancel(requestId: string): boolean {
    const controller = this.activeControllers.get(requestId);
    if (!controller) return false;
    controller.abort(new Error('Cancelled by user request.'));
    this.activeControllers.delete(requestId);
    return true;
  }

  async generateResponse(
    config: AiProviderConfigState,
    request: AiProviderRequest,
    externalSignal?: AbortSignal,
  ): Promise<AiProviderRawResult> {
    if (!config.enabled) {
      throw new AiError('AI_PROVIDER_UNAVAILABLE', 'Local Ollama provider is disabled.');
    }
    const endpointOrigin = validateLocalOllamaEndpoint(config.endpointUrl);
    const controller = new AbortController();
    this.activeControllers.set(request.requestId, controller);

    const onExternalAbort = () => controller.abort(externalSignal?.reason ?? new Error('Cancelled'));
    if (externalSignal) {
      if (externalSignal.aborted) {
        this.activeControllers.delete(request.requestId);
        throw new AiError('AI_REQUEST_CANCELLED', 'Local Ollama request was cancelled.');
      }
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    const timer = setTimeout(() => controller.abort(new Error('Timed out')), request.timeoutMs);

    try {
      const response = await this.fetchFn(`${endpointOrigin}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          model: request.modelName,
          stream: false,
          format: 'json',
          messages: [
            { role: 'system', content: request.systemInstruction },
            { role: 'user', content: request.promptText },
          ],
        }),
      });

      if (!response.ok) {
        const errBody = redactSecretsText(await response.text().catch(() => ''));
        throw new AiError(
          'AI_REQUEST_FAILED',
          `Local Ollama returned HTTP ${response.status}${errBody ? `: ${errBody.slice(0, 200)}` : ''}.`,
        );
      }

      const data = (await response.json()) as { message?: { content?: string }; response?: string };
      const rawText = (data.message?.content ?? data.response ?? '').trim();
      if (!rawText) {
        throw new AiError('AI_REQUEST_FAILED', 'Local Ollama returned an empty response body.');
      }

      return {
        providerId: 'ollama',
        modelName: request.modelName,
        rawText,
      };
    } catch (error) {
      if (error instanceof AiError) throw error;
      const msg = redactSecretsText(error instanceof Error ? error.message : String(error));
      if (controller.signal.aborted || /abort|cancel/i.test(msg)) {
        if (/timed out/i.test(String(controller.signal.reason))) {
          throw new AiError('AI_REQUEST_FAILED', `Local Ollama request timed out after ${request.timeoutMs} ms.`);
        }
        throw new AiError('AI_REQUEST_CANCELLED', 'Local Ollama request was cancelled.');
      }
      throw new AiError(
        'AI_PROVIDER_UNAVAILABLE',
        `Local Ollama is unavailable at ${endpointOrigin}: ${msg}`,
      );
    } finally {
      clearTimeout(timer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
      this.activeControllers.delete(request.requestId);
    }
  }
}
