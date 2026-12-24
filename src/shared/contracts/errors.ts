import { z } from 'zod';

export const IpcErrorCodeSchema = z.enum([
  'INVALID_SENDER',
  'INVALID_PAYLOAD',
  'UNKNOWN_CHANNEL',
  'FORBIDDEN_SETTING_KEY',
  'DATABASE_ERROR',
  'DATABASE_UNAVAILABLE',
  'BACKUP_FAILED',
  'CONFIG_ERROR',
  'LAB_NOT_FOUND',
  'TARGET_NOT_FOUND',
  'POLICY_DENIED',
  'APPROVAL_NOT_FOUND',
  'APPROVAL_INVALID_STATE',
  'APPROVAL_EXPIRED',
  'APPROVAL_MISMATCH',
  'JOB_NOT_FOUND',
  'JOB_INVALID_TRANSITION',
  'JOB_DUPLICATE_REQUEST',
  'PROVIDER_UNAVAILABLE',
  'ISOLATION_VERIFICATION_FAILED',
  'RESOURCE_LIMIT_EXCEEDED',
  'AUDIT_PERSISTENCE_FAILED',
  'IMAGE_UNAVAILABLE',
  'IMAGE_UNTRUSTED',
  'UNSAFE_CONFIGURATION',
  'OWNERSHIP_UNVERIFIED',
  'INVALID_STATE_TRANSITION',
  'CLEANUP_FAILED',
  'MISSION_NOT_FOUND',
  'MISSION_INVALID_DEFINITION',
  'MISSION_UNAVAILABLE',
  'MISSION_INSTANCE_NOT_FOUND',
  'OBJECTIVE_LOCKED',
  'CHALLENGE_REJECTED',
  'EVIDENCE_INVALID',
  'VALIDATION_FAILED',
  'TOOL_NOT_FOUND',
  'TOOL_UNAVAILABLE',
  'TOOL_DEPENDENCY_MISSING',
  'OPERATION_NOT_FOUND',
  'SESSION_NOT_FOUND',
  'SESSION_CLOSED',
  'SESSION_LIMIT_EXCEEDED',
  'SCOPE_VIOLATION',
  'DEFENSIVE_SOURCE_UNAVAILABLE',
  'DEFENSIVE_NOT_FOUND',
  'RESPONSE_ACTION_UNAVAILABLE',
  'INVALID_ALERT_TRANSITION',
  'INVESTIGATION_NOT_FOUND',
  'ALERT_NOT_FOUND',
  'RULE_NOT_FOUND',
  'CROSS_LAB_LINK_DENIED',
  'ENV_NOT_FOUND',
  'ENV_NETWORK_NOT_FOUND',
  'ENV_TEMPLATE_NOT_FOUND',
  'ENV_MULTI_HOME_DENIED',
  'ENV_CROSS_LAB_DENIED',
  'ENV_POLICY_UNENFORCEABLE',
  'VM_PROVIDER_UNAVAILABLE',
  'VM_OWNERSHIP_UNVERIFIED',
  'FORENSIC_CASE_NOT_FOUND',
  'FORENSIC_EVIDENCE_NOT_FOUND',
  'FORENSIC_INTEGRITY_MISMATCH',
  'FORENSIC_UNSUPPORTED_FORMAT',
  'FORENSIC_PAYLOAD_TOO_LARGE',
  'FORENSIC_PARSE_FAILED',
  'FORENSIC_CAPTURE_UNAVAILABLE',
  'FORENSIC_CROSS_CASE_DENIED',
  'FORENSIC_REPORT_NOT_FOUND',
  'FORENSIC_IOC_NOT_FOUND',
  'AI_PROVIDER_UNAVAILABLE',
  'AI_NOT_CONFIGURED',
  'AI_CREDENTIAL_UNAVAILABLE',
  'AI_REQUEST_CANCELLED',
  'AI_REQUEST_FAILED',
  'AI_CONTEXT_ERROR',
  'AI_PROPOSAL_NOT_FOUND',
  'AI_PROPOSAL_REJECTED',
  'ACADEMY_NOT_FOUND',
  'ACADEMY_VALIDATION_ERROR',
  'AUTHORING_DRAFT_NOT_FOUND',
  'AUTHORING_INVALID_STATE',
  'AUTHORING_VALIDATION_FAILED',
  'INTERNAL_ERROR',
]);

export type IpcErrorCode = z.infer<typeof IpcErrorCodeSchema>;

export const IpcErrorSchema = z
  .object({
    code: IpcErrorCodeSchema,
    message: z.string().min(1).max(500),
    details: z.string().max(1000).optional(),
  })
  .strict();

export type IpcError = z.infer<typeof IpcErrorSchema>;

export type IpcResult<T> =
  | { ok: true; data: T }
  | { ok: false; error: IpcError };

export function ipcOk<T>(data: T): IpcResult<T> {
  return { ok: true, data };
}

export function ipcFail(code: IpcErrorCode, message: string, details?: string): IpcResult<never> {
  return {
    ok: false,
    error: details ? { code, message, details } : { code, message },
  };
}

export function createIpcResultSchema<T extends z.ZodTypeAny>(dataSchema: T) {
  return z.discriminatedUnion('ok', [
    z.object({ ok: z.literal(true), data: dataSchema }).strict(),
    z.object({ ok: z.literal(false), error: IpcErrorSchema }).strict(),
  ]);
}
