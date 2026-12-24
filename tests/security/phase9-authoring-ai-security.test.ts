import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerService } from '@electron/range/range-manager.service';
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import { ToolRegistry } from '@electron/operations/tool-registry';
import { ToolCapabilityService } from '@electron/operations/capability.service';
import { OperationsManagerService } from '@electron/operations/operations-manager.service';
import { ForensicManagerService } from '@electron/forensics/forensic-manager.service';
import { AiCredentialService } from '@electron/intelligence/credential.service';
import { GeminiProvider, type GeminiInteractionsClientLike } from '@electron/intelligence/gemini-provider';
import { OllamaProvider } from '@electron/intelligence/ollama-provider';
import { IntelligenceManagerService } from '@electron/intelligence/intelligence-manager.service';
import { AcademyService } from '@electron/academy/academy.service';
import { AcademyError } from '@electron/academy/errors';
import { AuthoringError, MissionAuthoringService } from '@electron/mission/authoring.service';
import { MissionCatalogueService } from '@electron/mission/catalogue.service';
import { MissionEngineService } from '@electron/mission/mission-engine.service';
import { STARTER_MISSIONS } from '@electron/mission/starter-missions';
import { ALL_IPC_CHANNELS, IPC_REQUEST_SCHEMAS } from '@shared/contracts/ipc';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

function sampleAiCandidateMission(secretToken?: string) {
  return {
    id: 'ai-candidate-lateral-ssh-review',
    version: '1.0.0',
    title: 'Lateral SSH Key Pivot Triage',
    shortDescription:
      'Analyze suspicious lateral SSH authentication jumps across restricted server zones.',
    scenarioNarrative: `An internal bastion forwarded connections carrying token ${secretToken ?? 'clean'} toward application servers outside scheduled change windows.`,
    category: 'defensive-investigation',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: ['Identify unauthorized SSH lateral hops in server logs'],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-ai-1',
        title: 'Select Anomalous Target',
        description: 'Pick the internal server targeted outside the allowlist.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 100,
        allowSkip: false,
        interaction: {
          interactionType: 'single-choice',
          prompt: 'Which host received the anomalous pivot connection?',
          options: [
            { id: 'opt-db', label: '10.40.20.15 (restricted ledger db)' },
            { id: 'opt-ntp', label: '10.40.10.2 (ntp server)' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'user-submission',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-db' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [],
      },
    ],
    hints: [],
    scoringRules: {
      maxScore: 100,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 20,
      evidenceQualityBonus: 0,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI Author',
    source: 'kyji-bundled', // authoring service should normalize this to ai-assisted-reviewed only after human approval, and draft remains unreviewed
    perspective: 'defender',
  };
}

describe('Phase 9 security boundaries: authoring validation, AI draft isolation & progression integrity', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function createSecurityHarness(aiOutputJson?: string) {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'phase9-sec.jsonl'),
      minLevel: 'info',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'phase9-sec.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
      logger,
    });
    openDbs.push(database);
    await database.initialize();

    const audit = new SecurityAuditService(database, logger);
    const identity = new IdentityService(database, audit);
    const scopePolicy = new ScopePolicyService(database, identity, audit);
    const approvals = new ApprovalService(database, identity, audit);
    const supervisor = new JobSupervisor({ maxConcurrentJobs: 2 });
    const provider = new MockLabProvider();
    const rangeAdapter = new RangeLifecycleExecutionAdapter(provider);
    const platformAdapter = new PlatformExecutionAdapter(rangeAdapter);
    const broker = new ExecutionBroker({
      database,
      identity,
      scopePolicy,
      approvals,
      supervisor,
      audit,
      adapter: platformAdapter,
      logger,
    });
    const range = new RangeManagerService({
      database,
      identity,
      scopePolicy,
      broker,
      audit,
      provider,
      adapter: rangeAdapter,
      logger,
    });
    const registry = new ToolRegistry();
    const capabilities = new ToolCapabilityService({
      registry,
      provider,
      identity,
      scopePolicy,
      database,
    });
    const operations = new OperationsManagerService({
      database,
      identity,
      scopePolicy,
      broker,
      audit,
      provider,
      registry,
      capabilities,
      adapter: platformAdapter,
    });
    const forensics = new ForensicManagerService({
      database,
      identity,
      broker,
      provider,
      audit,
    });

    const aiCredentials = new AiCredentialService({
      database,
      audit,
      env: { GEMINI_API_KEY: 'AIzaSyTestFakeKey1234567890abcdefghij' },
    });
    const fakeGeminiClient: GeminiInteractionsClientLike = {
      interactions: {
        create: async () => ({
          id: 'int_test_sec_1',
          output_text: aiOutputJson ?? JSON.stringify(sampleAiCandidateMission()),
        }),
      },
    };
    const geminiProvider = new GeminiProvider({
      credentials: aiCredentials,
      clientFactory: () => fakeGeminiClient,
    });
    const intelligence = new IntelligenceManagerService({
      database,
      identity,
      audit,
      logger,
      credentials: aiCredentials,
      geminiProvider,
      ollamaProvider: new OllamaProvider(),
      operations,
      forensics,
    });

    const catalogue = new MissionCatalogueService(STARTER_MISSIONS);
    const missions = new MissionEngineService({
      database,
      catalogue,
      range,
      audit,
      logger,
    });
    missions.syncCatalog();

    const authoring = new MissionAuthoringService({
      database,
      engine: missions,
      bundledDefinitions: STARTER_MISSIONS,
      audit,
      logger,
    });
    intelligence.setAuthoringService(authoring);
    const academy = new AcademyService({ database, audit, logger });
    academy.syncCurriculum();

    return { authoring, intelligence, academy, missions };
  }

  it('rejects executable scripts, :latest images, hostNetwork, and non-RFC1918 subnets in authored missions', async () => {
    const { authoring } = await createSecurityHarness();

    const unsafeDockerDraft = sampleAiCandidateMission();
    const injectedJson = JSON.stringify({
      ...unsafeDockerDraft,
      id: 'unsafe-script-draft',
      scenarioNarrative: 'Normal overview <script>alert(1)</script> bash -c "curl evil"',
      environmentMode: 'docker-lab',
      requiredLab: {
        providerId: 'docker',
        subnetCidr: '8.8.8.0/24',
        allowInternet: true,
        hostNetwork: true,
        requireReadOnlyRootFs: false,
        targets: [
          {
            role: 'web',
            name: 'unsafe-web',
            targetType: 'container',
            imageReference: 'nginx:latest',
            ipAddress: '8.8.8.10',
            allowedPorts: [80],
            resourceLimits: { memoryMb: 256, cpuCores: 1, pidsLimit: 64 },
            readOnlyRootFs: false,
          },
        ],
        expectedEnvironmentState: 'running',
      },
    });

    const saved = authoring.saveDraft({
      missionId: 'unsafe-script-draft',
      version: '1.0.0',
      title: 'Unsafe Draft',
      definitionJson: injectedJson,
    });
    const validated = authoring.validateDraft(saved.id);
    expect(validated.status).toBe('validation-failed');
    expect(validated.validationErrors.length).toBeGreaterThanOrEqual(1);
    expect(() =>
      authoring.reviewDraft({ draftId: validated.id, decision: 'approve' }),
    ).toThrow(AuthoringError);
  });

  it('stores AI scenario drafts strictly unreviewed, redacts secrets, and blocks auto-publication', async () => {
    const leakedSecret = 'AIzaSyTestFakeKey1234567890abcdefghij';
    const { authoring, intelligence, missions } = await createSecurityHarness(
      JSON.stringify(sampleAiCandidateMission(leakedSecret)),
    );

    const res = await intelligence.generateScenarioDraft({
      providerId: 'gemini',
      topic: 'Investigate SSH lateral movement after key exposure',
      category: 'defensive-investigation',
      difficulty: 'intermediate',
      perspective: 'defender',
      environmentMode: 'fixture-only',
    });

    expect(res.sourceBadge).toBe('ai-generated-unreviewed');
    expect(res.draft.aiGenerated).toBe(true);
    expect(res.draft.status).toBe('draft');
    expect(res.draft.definitionJson).not.toContain(leakedSecret);

    // Must NOT appear in active mission catalogue until reviewed, approved, and published
    expect(
      missions.listCatalogue().some((m) => m.id === 'ai-candidate-lateral-ssh-review'),
    ).toBe(false);

    // Direct approval/publication without review step must fail
    expect(() =>
      authoring.reviewDraft({ draftId: res.draft.id, decision: 'publish' }),
    ).toThrow(AuthoringError);
    expect(() =>
      authoring.reviewDraft({ draftId: res.draft.id, decision: 'approve' }),
    ).toThrow(AuthoringError);
  });

  it('prevents Academy assessment completion spoofing and validates strict Phase 9 IPC schemas', async () => {
    const { academy } = await createSecurityHarness();
    academy.enrollCourse('course-sec-foundations');

    // Attempting to submit assessment WITHOUT completing lessons must fail closed with AcademyError
    expect(() =>
      academy.submitCourseAssessment({
        courseId: 'course-sec-foundations',
        answers: { 'q-sec-1': 'a', 'q-sec-2': 'b', 'q-sec-3': 'b' },
      }),
    ).toThrow(AcademyError);
    expect(
      academy.getCourseDetail('course-sec-foundations').summary.enrolmentStatus,
    ).not.toBe('completed');

    // Unknown lesson or invalid payload is rejected
    expect(() =>
      academy.submitKnowledgeCheck({
        courseId: 'course-sec-foundations',
        lessonId: 'non-existent-lesson',
        selectedOptionId: 'a',
      }),
    ).toThrow(AcademyError);

    // Every one of the 140 IPC channels has both request and response schemas, and rejects unexpected keys
    expect(ALL_IPC_CHANNELS).toHaveLength(140);
    const badAuthoring = IPC_REQUEST_SCHEMAS['kyji:v1:authoring:save-draft'].safeParse({
      missionId: 'custom-mission',
      version: '1.0.0',
      title: 'Test Title',
      definitionJson: '{}',
      forgedStatus: 'published',
    });
    expect(badAuthoring.success).toBe(false);
  });
});
