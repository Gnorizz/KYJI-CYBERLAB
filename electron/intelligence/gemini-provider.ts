import { GoogleGenAI } from '@google/genai';
import type { AiProviderCapabilities } from '@shared/contracts/ai';
import { redactSecretsText } from '../security/redaction';
import type { AiCredentialService } from './credential.service';
import { AiError } from './errors';
import type {
  AiProvider,
  AiProviderConfigState,
  AiProviderRawResult,
  AiProviderRequest,
  AiValidationResult,
} from './provider';

export const GEMINI_SUPPORTED_MODELS = [
  'gemini-helium',
  'gemini-3.5-flash-lite',
  'gemini-4-hydrogen',
] as const;

const DEPRECATED_OR_BLOCKED_MODELS = new Set([
  'gemini-1.5-flash',
  'gemini-1.5-pro',
  'gemini-pro',
  'gemini-2.0-flash',
  'gemini-2.0-pro',
  'gemini-2.0-flash-thinking',
]);

export interface GeminiInteractionsClientLike {
  interactions: {
    create(params: Record<string, unknown>, options?: Record<string, unknown>): Promise<{
      id?: string;
      output_text?: string;
      steps?: Array<{ type?: string; text?: string; content?: Array<{ type?: string; text?: string }> }>;
    }>;
  };
}

export function isValidGeminiModelName(modelName: string): boolean {
  const trimmed = modelName.trim();
  if (trimmed.length < 3 || trimmed.length > 100) return false;
  if (DEPRECATED_OR_BLOCKED_MODELS.has(trimmed)) return false;
  return /^[a-z0-9][a-z0-9.-]*$/.test(trimmed);
}

function mapThinkingLevelForModel(
  model: string,
  level: AiProviderConfigState['thinkingLevel'],
): 'minimal' | 'low' | 'medium' | 'high' | undefined {
  if (model === 'gemini-4-hydrogen' && level === 'minimal') {
    return 'low';
  }
  return level;
}

function extractInteractionOutput(res: {
  output_text?: string;
  steps?: Array<{ type?: string; text?: string; content?: Array<{ type?: string; text?: string }> }>;
}): string {
  if (typeof res.output_text === 'string' && res.output_text.trim().length > 0) {
    return res.output_text;
  }
  const chunks: string[] = [];
  for (const step of res.steps ?? []) {
    if (typeof step.text === 'string') {
      chunks.push(step.text);
    }
    for (const part of step.content ?? []) {
      if (part.type === 'text' && typeof part.text === 'string') {
        chunks.push(part.text);
      }
    }
  }
  return chunks.join('\n').trim();
}

/**
 * Cloud Gemini provider using the modern `@google/genai` Interactions API
 * (`ai.interactions.create`) strictly from the Electron main process.
 *
 * Security & privacy invariants:
 * - Zero server-side retention (`store: false`).
 * - Credentials stay strictly in main-process memory; scrubbed from all errors.
 * - No simulated fallback on missing key or network/API failures.
 */
export class GeminiProvider implements AiProvider {
  readonly id = 'gemini' as const;
  private readonly credentials: AiCredentialService;
  private readonly clientFactory: (apiKey: string) => GeminiInteractionsClientLike;
  private readonly activeControllers = new Map<string, AbortController>();

  constructor(params: {
    credentials: AiCredentialService;
    clientFactory?: (apiKey: string) => GeminiInteractionsClientLike;
  }) {
    this.credentials = params.credentials;
    this.clientFactory =
      params.clientFactory ??
      ((apiKey: string) =>
        new GoogleGenAI({
          apiKey,
          httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
        }) as unknown as GeminiInteractionsClientLike);
  }

  async getCapabilities(config: AiProviderConfigState): Promise<AiProviderCapabilities> {
    const cred = this.credentials.getCredentialStatus('gemini');
    const modelValid = isValidGeminiModelName(config.modelName);

    let status: AiProviderCapabilities['status'] = 'ready';
    let detail = `Gemini Interactions API ready (${config.modelName}; credential source: ${cred.source}).`;

    if (!config.enabled) {
      status = 'unavailable';
      detail = 'Gemini provider is disabled in configuration.';
    } else if (!modelValid) {
      status = 'unconfigured';
      detail = `Configured Gemini model "${config.modelName}" is unsupported or deprecated.`;
    } else if (!cred.hasCredential) {
      status = 'unconfigured';
      detail =
        'No Gemini API key configured in main-process GEMINI_API_KEY environment or OS credential vault.';
    }

    return {
      providerId: 'gemini',
      displayName: 'Google Gemini (Cloud)',
      kind: 'cloud',
      isActive: config.isActive,
      enabled: config.enabled,
      status,
      selectedModel: config.modelName,
      availableModels: [...GEMINI_SUPPORTED_MODELS],
      endpointUrl: null,
      thinkingLevel: config.thinkingLevel,
      credentialSource: cred.source,
      osEncryptionAvailable: cred.osEncryptionAvailable,
      supportsCancellation: true,
      supportsStructuredOutput: true,
      detail,
      checkedAt: new Date().toISOString(),
    };
  }

  async validateConfiguration(config: AiProviderConfigState): Promise<AiValidationResult> {
    const caps = await this.getCapabilities(config);
    return {
      providerId: 'gemini',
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
      throw new AiError('AI_PROVIDER_UNAVAILABLE', 'Gemini provider is currently disabled.');
    }
    if (!isValidGeminiModelName(request.modelName)) {
      throw new AiError(
        'AI_NOT_CONFIGURED',
        `Gemini model "${request.modelName}" is not supported or is deprecated.`,
      );
    }

    const apiKey = this.credentials.resolveGeminiApiKey();
    if (!apiKey) {
      throw new AiError(
        'AI_CREDENTIAL_UNAVAILABLE',
        'Gemini API key is not configured in main-process environment (GEMINI_API_KEY) or OS vault.',
      );
    }

    const controller = new AbortController();
    this.activeControllers.set(request.requestId, controller);

    const onExternalAbort = () => {
      controller.abort(externalSignal?.reason ?? new Error('Cancelled'));
    };
    if (externalSignal) {
      if (externalSignal.aborted) {
        this.activeControllers.delete(request.requestId);
        throw new AiError('AI_REQUEST_CANCELLED', 'AI request was cancelled before transmission.');
      }
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    let timeoutTimer: ReturnType<typeof setTimeout> | null = null;
    const timeoutPromise = new Promise<never>((_, reject) => {
      timeoutTimer = setTimeout(() => {
        controller.abort(new Error('Timed out'));
        reject(new AiError('AI_REQUEST_FAILED', `Gemini request timed out after ${request.timeoutMs} ms.`));
      }, request.timeoutMs);
    });

    const abortPromise = new Promise<never>((_, reject) => {
      controller.signal.addEventListener(
        'abort',
        () => {
          reject(new AiError('AI_REQUEST_CANCELLED', 'Gemini request was cancelled.'));
        },
        { once: true },
      );
    });

    try {
      const client = this.clientFactory(apiKey);
      const effectiveThinking = mapThinkingLevelForModel(request.modelName, request.thinkingLevel);

      const apiPromise = client.interactions.create(
        {
          model: request.modelName,
          input: request.promptText,
          system_instruction: request.systemInstruction,
          response_format: {
            type: 'text',
            mime_type: 'application/json',
            schema: request.responseJsonSchema,
          },
          ...(effectiveThinking
            ? { generation_config: { thinking_level: effectiveThinking } }
            : {}),
          store: false,
        },
        { signal: controller.signal },
      );

      const interaction = await Promise.race([apiPromise, timeoutPromise, abortPromise]);
      const rawText = extractInteractionOutput(interaction);
      if (!rawText) {
        throw new AiError('AI_REQUEST_FAILED', 'Gemini returned an empty response body.');
      }

      return {
        providerId: 'gemini',
        modelName: request.modelName,
        rawText,
        interactionId: interaction.id,
      };
    } catch (error) {
      if (error instanceof AiError) {
        throw error;
      }
      const message = redactSecretsText(error instanceof Error ? error.message : String(error)).replaceAll(
        apiKey,
        '[REDACTED]',
      );
      if (/abort|cancel/i.test(message)) {
        throw new AiError('AI_REQUEST_CANCELLED', 'Gemini request was cancelled.');
      }
      throw new AiError('AI_REQUEST_FAILED', `Gemini API call failed: ${message}`);
    } finally {
      if (timeoutTimer) clearTimeout(timeoutTimer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
      this.activeControllers.delete(request.requestId);
    }
  }
}
