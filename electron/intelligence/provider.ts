import type {
  AiProviderCapabilities,
  AiProviderId,
  AiThinkingLevel,
} from '@shared/contracts/ai';

export interface AiValidationResult {
  readonly providerId: AiProviderId;
  readonly valid: boolean;
  readonly status: AiProviderCapabilities['status'];
  readonly detail: string;
  readonly checkedAt: string;
}

export interface AiProviderConfigState {
  readonly providerId: AiProviderId;
  readonly isActive: boolean;
  readonly enabled: boolean;
  readonly modelName: string;
  readonly endpointUrl: string | null;
  readonly thinkingLevel: AiThinkingLevel;
  readonly updatedAt: string;
}

export interface AiProviderRequest {
  readonly requestId: string;
  readonly modelName: string;
  readonly thinkingLevel: AiThinkingLevel;
  readonly systemInstruction: string;
  readonly promptText: string;
  readonly responseJsonSchema: Record<string, unknown>;
  readonly timeoutMs: number;
}

export interface AiProviderRawResult {
  readonly providerId: AiProviderId;
  readonly modelName: string;
  readonly rawText: string;
  readonly interactionId?: string;
}

/**
 * Provider abstraction separating the Intelligence Engine from specific
 * cloud or local AI model backends (Technical Architecture §6).
 *
 * Security invariants:
 * - Providers receive ONLY secret-redacted context and untrusted-data wrappers.
 * - Providers NEVER hold raw credentials outside main-process memory.
 * - Providers NEVER obtain lab scope, approvals, or execution authority.
 */
export interface AiProvider {
  readonly id: AiProviderId;
  getCapabilities(config: AiProviderConfigState): Promise<AiProviderCapabilities>;
  validateConfiguration(config: AiProviderConfigState): Promise<AiValidationResult>;
  generateResponse(
    config: AiProviderConfigState,
    request: AiProviderRequest,
    externalSignal?: AbortSignal,
  ): Promise<AiProviderRawResult>;
  cancel(requestId: string): boolean;
}
