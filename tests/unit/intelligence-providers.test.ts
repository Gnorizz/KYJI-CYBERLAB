import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { AiCredentialService } from '@electron/intelligence/credential.service';
import { GeminiProvider } from '@electron/intelligence/gemini-provider';
import { OllamaProvider, validateLocalOllamaEndpoint } from '@electron/intelligence/ollama-provider';
import type { AiProviderConfigState } from '@electron/intelligence/provider';
import { DatabaseService } from '@electron/services/database.service';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Intelligence Providers (Gemini & Ollama)', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function initDb(env: Record<string, string> = {}) {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'ai.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
    });
    openDbs.push(database);
    await database.initialize();
    const audit = new SecurityAuditService(database);
    const credentials = new AiCredentialService({ database, audit, env });
    return { database, audit, credentials };
  }

  const baseGeminiCfg: AiProviderConfigState = {
    providerId: 'gemini',
    isActive: true,
    enabled: true,
    modelName: 'gemini-helium',
    endpointUrl: null,
    thinkingLevel: 'medium',
    updatedAt: '2026-01-01T00:00:00.000Z',
  };

  it('validates Gemini configuration, rejects deprecated models, and scrubs secrets from upstream errors', async () => {
    const { credentials } = await initDb();
    const noKeyProvider = new GeminiProvider({ credentials });

    const unconfigured = await noKeyProvider.validateConfiguration(baseGeminiCfg);
    expect(unconfigured.valid).toBe(false);
    expect(unconfigured.status).toBe('unconfigured');

    await expect(
      noKeyProvider.generateResponse(baseGeminiCfg, {
        requestId: 'req-1',
        modelName: 'gemini-helium',
        thinkingLevel: 'medium',
        systemInstruction: 'sys',
        promptText: 'prompt',
        responseJsonSchema: { type: 'object', properties: {} },
        timeoutMs: 5000,
      }),
    ).rejects.toThrow(/not configured/i);

    const { credentials: withKey } = await initDb({
      GEMINI_API_KEY: 'AIzaTestSecretKeyValue1234567890abcd',
    });

    const deprecatedCheck = await new GeminiProvider({ credentials: withKey }).validateConfiguration({
      ...baseGeminiCfg,
      modelName: 'gemini-1.5-pro',
    });
    expect(deprecatedCheck.valid).toBe(false);

    let capturedRequest: Record<string, unknown> | null = null;
    const okProvider = new GeminiProvider({
      credentials: withKey,
      clientFactory: () => ({
        interactions: {
          create: async (params) => {
            capturedRequest = params;
            return { id: 'int-1', output_text: '{"summary":"ok","observedFacts":[],"interpretations":[],"uncertainties":[],"recommendations":[],"proposedActions":[]}' };
          },
        },
      }),
    });

    const okCheck = await okProvider.validateConfiguration(baseGeminiCfg);
    expect(okCheck.valid).toBe(true);

    const result = await okProvider.generateResponse(baseGeminiCfg, {
      requestId: 'req-2',
      modelName: 'gemini-helium',
      thinkingLevel: 'medium',
      systemInstruction: 'sys',
      promptText: 'hello',
      responseJsonSchema: { type: 'object', properties: { summary: { type: 'string' } } },
      timeoutMs: 5000,
    });
    expect(result.rawText).toContain('"summary":"ok"');
    expect(capturedRequest?.['store']).toBe(false);

    // Ensure raw API key is scrubbed if echoed in an upstream exception
    const errProvider = new GeminiProvider({
      credentials: withKey,
      clientFactory: () => ({
        interactions: {
          create: async () => {
            throw new Error('Rejected key AIzaTestSecretKeyValue1234567890abcd in upstream call');
          },
        },
      }),
    });
    try {
      await errProvider.generateResponse(baseGeminiCfg, {
        requestId: 'req-err',
        modelName: 'gemini-helium',
        thinkingLevel: 'medium',
        systemInstruction: 'sys',
        promptText: 'hello',
        responseJsonSchema: { type: 'object', properties: { summary: { type: 'string' } } },
        timeoutMs: 5000,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as Error).message).not.toContain('AIzaTestSecretKeyValue1234567890abcd');
      expect((err as Error).message).toContain('[REDACTED]');
    }
  });

  it('supports cancellation of in-flight Gemini requests', async () => {
    const { credentials } = await initDb({
      GEMINI_API_KEY: 'AIzaTestCancelSecret1234567890abcdef',
    });
    const provider = new GeminiProvider({
      credentials,
      clientFactory: () => ({
        interactions: {
          create: () =>
            new Promise((resolve) => {
              setTimeout(() => resolve({ output_text: '{}' }), 2000);
            }),
        },
      }),
    });

    const pending = provider.generateResponse(baseGeminiCfg, {
      requestId: 'req-cancel-1',
      modelName: 'gemini-helium',
      thinkingLevel: 'low',
      systemInstruction: 'sys',
      promptText: 'wait',
      responseJsonSchema: { type: 'object', properties: {} },
      timeoutMs: 10000,
    });
    expect(provider.cancel('req-cancel-1')).toBe(true);
    await expect(pending).rejects.toThrow(/cancelled/i);
  });

  it('enforces loopback-only Ollama endpoints, detects models, and fails honestly when daemon is absent', async () => {
    expect(validateLocalOllamaEndpoint('http://127.0.0.1:11434')).toBe('http://127.0.0.1:11434');
    expect(validateLocalOllamaEndpoint('http://localhost:11434')).toBe('http://localhost:11434');
    expect(() => validateLocalOllamaEndpoint('https://169.254.169.254/latest')).toThrow(/loopback/i);
    expect(() => validateLocalOllamaEndpoint('http://10.0.0.5:11434')).toThrow(/loopback/i);

    const cfg: AiProviderConfigState = {
      providerId: 'ollama',
      isActive: false,
      enabled: true,
      modelName: 'llama3.2',
      endpointUrl: 'http://127.0.0.1:11434',
      thinkingLevel: 'medium',
      updatedAt: '2026-01-01T00:00:00.000Z',
    };

    const offlineOllama = new OllamaProvider(async () => {
      throw new Error('ECONNREFUSED');
    });
    const offlineCaps = await offlineOllama.getCapabilities(cfg);
    expect(offlineCaps.status).toBe('unavailable');
    expect(offlineCaps.availableModels).toEqual([]);

    const onlineOllama = new OllamaProvider(async (url) => {
      if (String(url).endsWith('/api/tags')) {
        return new Response(
          JSON.stringify({ models: [{ name: 'llama3.2:latest' }, { name: 'qwen2.5:7b' }] }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          message: {
            content: JSON.stringify({
              summary: 'Local analysis',
              observedFacts: [],
              interpretations: [],
              uncertainties: [],
              recommendations: [],
              proposedActions: [],
            }),
          },
        }),
        { status: 200 },
      );
    });
    const onlineCaps = await onlineOllama.getCapabilities(cfg);
    expect(onlineCaps.status).toBe('ready');
    expect(onlineCaps.availableModels).toEqual(['llama3.2:latest', 'qwen2.5:7b']);

    const reply = await onlineOllama.generateResponse(cfg, {
      requestId: 'oll-1',
      modelName: 'llama3.2',
      thinkingLevel: 'medium',
      systemInstruction: 'sys',
      promptText: 'analyze',
      responseJsonSchema: {},
      timeoutMs: 5000,
    });
    expect(reply.providerId).toBe('ollama');
    expect(reply.rawText).toContain('Local analysis');
  });
});
