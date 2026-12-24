import { z } from 'zod';
import {
  AiObservedFactRefSchema,
  AiInterpretationItemSchema,
  AiProposalToolIdSchema,
  AiRecommendationItemSchema,
  AiStructuredResponseSchema,
  type AiStructuredResponse,
} from '@shared/contracts/ai';
import { redactSecretsText } from '../security/redaction';
import type { AuthorizedTargetRef } from './context-builder';
import { AiError } from './errors';

export const RawAiProposalDraftSchema = z
  .object({
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    toolId: AiProposalToolIdSchema,
    riskLevel: z.enum(['low', 'medium', 'high']).default('low'),
    rationale: z.string().min(1).max(400),
    expectedEffect: z.string().min(1).max(400),
    parameters: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).default({}),
  })
  .strict();

export const RawModelPayloadSchema = z
  .object({
    summary: z.string().min(1).max(3000),
    observedFacts: z.array(AiObservedFactRefSchema).max(25).default([]),
    interpretations: z.array(AiInterpretationItemSchema).max(20).default([]),
    uncertainties: z.array(z.string().min(1).max(400)).max(15).default([]),
    recommendations: z.array(AiRecommendationItemSchema).max(15).default([]),
    proposedActions: z.array(RawAiProposalDraftSchema).max(5).default([]),
  })
  .strict();

export type ValidatedProposedActionDraft = z.infer<typeof RawAiProposalDraftSchema>;

export interface ParsedAiOutput {
  readonly structured: AiStructuredResponse;
  readonly validProposals: ValidatedProposedActionDraft[];
  readonly rejectedProposalCount: number;
}

export const AI_RESPONSE_JSON_SCHEMA: Record<string, unknown> = {
  type: 'object',
  properties: {
    summary: { type: 'string', description: 'Concise factual summary distinguishing observed evidence from interpretation.' },
    observedFacts: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          statement: { type: 'string' },
          sourceRef: { type: 'string', description: 'Exact ID from context (e.g., evidence, run, event, or session ID).' },
        },
        required: ['statement', 'sourceRef'],
      },
    },
    interpretations: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          statement: { type: 'string' },
          confidence: { type: 'string', enum: ['low', 'medium', 'high'] },
          basis: { type: 'string' },
        },
        required: ['statement', 'confidence', 'basis'],
      },
    },
    uncertainties: {
      type: 'array',
      items: { type: 'string' },
    },
    recommendations: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          action: { type: 'string' },
          rationale: { type: 'string' },
          riskLevel: { type: 'string', enum: ['low', 'medium', 'high'] },
        },
        required: ['action', 'rationale', 'riskLevel'],
      },
    },
    proposedActions: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          labId: { type: 'string' },
          targetId: { type: 'string' },
          toolId: {
            type: 'string',
            enum: [
              'network-discovery',
              'service-enumeration',
              'http-inspection',
              'dns-inspection',
              'web-security-check',
              'forensic-collect-artifact',
            ],
          },
          riskLevel: { type: 'string', enum: ['low', 'medium', 'high'] },
          rationale: { type: 'string' },
          expectedEffect: { type: 'string' },
          parameters: { type: 'object' },
        },
        required: ['labId', 'targetId', 'toolId', 'riskLevel', 'rationale', 'expectedEffect'],
      },
    },
  },
  required: ['summary', 'observedFacts', 'interpretations', 'uncertainties', 'recommendations'],
};

function extractJsonObject(raw: string): unknown {
  const trimmed = raw.trim();
  const fencedMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fencedMatch?.[1]?.trim() ?? trimmed;
  try {
    return JSON.parse(candidate);
  } catch {
    const start = candidate.indexOf('{');
    const end = candidate.lastIndexOf('}');
    if (start >= 0 && end > start) {
      return JSON.parse(candidate.slice(start, end + 1));
    }
    throw new AiError('AI_REQUEST_FAILED', 'AI provider response did not contain valid structured JSON.');
  }
}

/**
 * Validates model output against strict epistemic schemas and drops any
 * proposed action referencing out-of-scope or non-existent labs/targets.
 */
export function parseAndSanitizeAiOutput(
  rawText: string,
  authorizedTargets: readonly AuthorizedTargetRef[],
): ParsedAiOutput {
  const parsedJson = extractJsonObject(rawText);
  const validated = RawModelPayloadSchema.safeParse(parsedJson);
  if (!validated.success) {
    throw new AiError(
      'AI_REQUEST_FAILED',
      `AI provider response failed schema validation: ${validated.error.issues[0]?.message ?? 'malformed structure'}`,
    );
  }

  const data = validated.data;
  const structured: AiStructuredResponse = AiStructuredResponseSchema.parse({
    summary: redactSecretsText(data.summary),
    observedFacts: data.observedFacts.map((f) => ({
      statement: redactSecretsText(f.statement),
      sourceRef: redactSecretsText(f.sourceRef),
    })),
    interpretations: data.interpretations.map((i) => ({
      statement: redactSecretsText(i.statement),
      confidence: i.confidence,
      basis: redactSecretsText(i.basis),
    })),
    uncertainties: data.uncertainties.map((u) => redactSecretsText(u)),
    recommendations: data.recommendations.map((r) => ({
      action: redactSecretsText(r.action),
      rationale: redactSecretsText(r.rationale),
      riskLevel: r.riskLevel,
    })),
  });

  const authorizedKeys = new Set(authorizedTargets.map((t) => `${t.labId}::${t.targetId}`));
  const validProposals: ValidatedProposedActionDraft[] = [];
  let rejectedProposalCount = 0;

  for (const proposal of data.proposedActions) {
    const key = `${proposal.labId}::${proposal.targetId}`;
    if (!authorizedKeys.has(key)) {
      rejectedProposalCount += 1;
      continue;
    }
    validProposals.push({
      ...proposal,
      rationale: redactSecretsText(proposal.rationale),
      expectedEffect: redactSecretsText(proposal.expectedEffect),
    });
  }

  return {
    structured,
    validProposals,
    rejectedProposalCount,
  };
}
