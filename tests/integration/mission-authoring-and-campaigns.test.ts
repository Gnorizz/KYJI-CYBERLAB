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
import { EnvironmentManagerService } from '@electron/environments/environment-manager.service';
import { ForensicManagerService } from '@electron/forensics/forensic-manager.service';
import { AcademyService } from '@electron/academy/academy.service';
import { AuthoringError, MissionAuthoringService } from '@electron/mission/authoring.service';
import { MissionCatalogueService } from '@electron/mission/catalogue.service';
import { MissionEngineService } from '@electron/mission/mission-engine.service';
import { STARTER_MISSIONS } from '@electron/mission/starter-missions';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

function buildValidCustomDraftJson(missionId = 'authored-dns-cache-audit') {
  return JSON.stringify(
    {
      id: missionId,
      version: '1.0.0',
      title: 'Authored DNS Cache Poisoning Review',
      shortDescription:
        'Controlled author-created scenario evaluating recursive resolver validation checks.',
      scenarioNarrative:
        'An internal recursive resolver returned forged answers for an internal banking subdomain during a maintenance window. Examine the query transaction fixture and identify the missing validation control.',
      category: 'network-security',
      difficulty: 'intermediate',
      estimatedMinutes: 15,
      learningObjectives: ['Identify DNS bailiwick and DNSSEC validation gaps in resolver configs'],
      environmentMode: 'fixture-only',
      requiredCapabilities: [],
      prerequisites: [],
      requiredLab: null,
      objectives: [
        {
          id: 'obj-authored-1',
          title: 'Pinpoint Missing Resolver Hardening',
          description: 'Select the control that rejects out-of-bailiwick glue records.',
          kind: 'primary',
          order: 1,
          dependsOn: [],
          points: 100,
          allowSkip: false,
          interaction: {
            interactionType: 'single-choice',
            prompt: 'Which resolver setting rejects out-of-bailiwick referral records?',
            options: [
              { id: 'opt-bailiwick', label: 'Strict bailiwick checking + DNSSEC validation' },
              { id: 'opt-open', label: 'Accept unsigned additional records from any zone' },
            ],
          },
          validation: {
            validatorType: 'choice-validator',
            validatorVersion: '1.0.0',
            trustLevel: 'user-submission',
            mode: 'all',
            conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-bailiwick' }],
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
      author: 'Local Author',
      source: 'user-authored',
      perspective: 'defender',
    },
    null,
    2,
  );
}

describe('Phase 9 Mission Authoring workflow, immutable versioning & Connected Campaign integration', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function createHarness() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'phase9-int.jsonl'),
      minLevel: 'info',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'phase9-int.sqlite'),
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
    provider.localImages.set('kyji-local/web-sandbox:1.0.0', {
      reference: 'kyji-local/web-sandbox:1.0.0',
      presentLocally: true,
      digest: 'sha256:' + 'b'.repeat(64),
      sizeBytes: 2048,
    });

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
    const environments = new EnvironmentManagerService({
      database,
      provider,
      identity,
      scopePolicy,
      broker,
      audit,
    });
    const envHandlers = environments.getExecutionHandlers();
    platformAdapter.bindEnvironmentHandler(envHandlers.dispatch, envHandlers.cleanup);

    const forensics = new ForensicManagerService({
      database,
      identity,
      broker,
      provider,
      audit,
    });

    const catalogue = new MissionCatalogueService(STARTER_MISSIONS);
    const academy = new AcademyService({ database, audit, logger });
    const missions = new MissionEngineService({
      database,
      catalogue,
      range,
      audit,
      logger,
      getProviderAvailability: () => provider.availability,
      onMissionCompleted: () => academy.syncMissionAchievements(),
    });
    missions.syncCatalog();

    const authoring = new MissionAuthoringService({
      database,
      engine: missions,
      bundledDefinitions: STARTER_MISSIONS,
      audit,
      logger,
    });

    academy.bindMissionMetadataProviders({
      getCampaignMeta: () =>
        missions.listCampaigns().map((c) => ({
          campaignId: c.id,
          codename: c.codename,
          missionIds: c.stages.map((s) => s.missionId),
        })),
      getTotalMissionsCount: () => catalogue.getAllDefinitions().filter((d) => !d.retired).length,
    });
    academy.syncCurriculum();

    return {
      database,
      audit,
      provider,
      broker,
      approvals,
      range,
      environments,
      forensics,
      missions,
      authoring,
      academy,
    };
  }

  it('validates drafts with field-path errors, enforces review -> approval -> immutable publication -> catalogue sync -> archival', async () => {
    const { database, missions, authoring } = await createHarness();

    // Save an invalid draft first to verify field-path diagnostics and failure state
    const badDraft = authoring.saveDraft({
      missionId: 'authored-broken-draft',
      version: '1.0.0',
      title: 'Broken Draft',
      definitionJson: JSON.stringify({ id: 'authored-broken-draft', title: 'Missing fields' }),
    });
    const validatedBad = authoring.validateDraft(badDraft.id);
    expect(validatedBad.status).toBe('validation-failed');
    expect(validatedBad.validationErrors.length).toBeGreaterThan(0);

    // Cannot submit failed draft without fixing
    expect(() =>
      authoring.reviewDraft({ draftId: validatedBad.id, decision: 'submit-for-review' }),
    ).toThrow(AuthoringError);

    // Create a valid draft and run full workflow
    const draft = authoring.saveDraft({
      missionId: 'authored-dns-cache-audit',
      version: '1.0.0',
      title: 'Authored DNS Cache Poisoning Review',
      definitionJson: buildValidCustomDraftJson('authored-dns-cache-audit'),
      authorNotes: 'Initial authored scenario',
    });
    expect(draft.status).toBe('draft');

    // Cannot publish directly from draft
    expect(() => authoring.reviewDraft({ draftId: draft.id, decision: 'publish' })).toThrow(
      AuthoringError,
    );

    const submitted = authoring.reviewDraft({
      draftId: draft.id,
      decision: 'submit-for-review',
      notes: 'Ready for QA review',
    });
    expect(submitted.status).toBe('ready-for-review');

    const approved = authoring.reviewDraft({
      draftId: draft.id,
      decision: 'approve',
      notes: 'Approved after verification',
    });
    expect(approved.status).toBe('approved');

    const published = authoring.reviewDraft({
      draftId: draft.id,
      decision: 'publish',
      notes: 'Published to live catalogue',
    });
    expect(published.status).toBe('published');

    // Catalogue should now expose 35 missions including the authored one, and it should be playable
    const cat = missions.listCatalogue();
    expect(cat).toHaveLength(35);
    const authoredItem = cat.find((m) => m.id === 'authored-dns-cache-audit')!;
    expect(authoredItem).toBeDefined();
    expect(authoredItem.source).toBe('user-authored');

    const started = missions.startMission({ missionId: 'authored-dns-cache-audit' });
    const submitRes = missions.submitChallenge({
      instanceId: started.id,
      objectiveId: 'obj-authored-1',
      submission: { interactionType: 'single-choice', selectedOptionId: 'opt-bailiwick' },
    });
    expect(submitRes.validation.verdict).toBe('verified');
    expect(submitRes.instance.state).toBe('completed');

    // Published snapshot is immutable in SQLite via triggers
    const db = database.getConnection();
    expect(() =>
      db
        .prepare("UPDATE authored_mission_versions SET content_sha256 = 'tampered' WHERE mission_id = 'authored-dns-cache-audit'")
        .run(),
    ).toThrow(/immutable/i);
    expect(() =>
      db
        .prepare("DELETE FROM authored_mission_versions WHERE mission_id = 'authored-dns-cache-audit'")
        .run(),
    ).toThrow(/cannot be deleted/i);

    // Review audit trail recorded submit-for-review, approve, and publish decisions
    const reviews = authoring.listReviews(draft.id);
    expect(reviews.length).toBeGreaterThanOrEqual(3);
    expect(reviews.some((r) => r.action === 'publish')).toBe(true);

    // Archiving removes mission from active starts while preserving existing completed history
    const archived = authoring.archivePublishedVersion('authored-dns-cache-audit', '1.0.0');
    expect(archived.retired).toBe(true);
    const afterArchiveItem = missions
      .listCatalogue()
      .find((m) => m.id === 'authored-dns-cache-audit');
    expect(afterArchiveItem).toBeUndefined();
    expect(() => missions.startMission({ missionId: 'authored-dns-cache-audit' })).toThrow();
    expect(
      missions
        .listHistory()
        .some((h) => h.missionId === 'authored-dns-cache-audit' && h.state === 'completed'),
    ).toBe(true);
  });

  it('evaluates trusted-forensic-case-check and connected campaign stages against persisted SQLite state', async () => {
    const { forensics, missions, database } = await createHarness();

    // Start Campaign 3 Stage 2 (Defender IR)
    const stage2 = missions.startMission({
      missionId: 'mission-campaign-corporate-shadow-def',
    });
    // Objective 2 checks Digital Forensics DB state: must return unavailable when no cases exist
    const unavailForensic = missions.submitChallenge({
      instanceId: stage2.id,
      objectiveId: 'obj-c3-def-forensic-case',
      submission: { interactionType: 'forensic-case-check' },
    });
    expect(unavailForensic.validation.verdict).toBe('unavailable');

    // Create real Phase 8 Forensic Case, check inconclusive when empty, then preserve integrity-verified evidence and add finding
    const fCase = forensics.createCase(
      {
        title: 'Halcyon SSRF Pivot Forensics',
        organisation: 'Halcyon Energy Grid',
        severity: 'high',
      },
      'test-analyst',
    );
    const failForensic = missions.submitChallenge({
      instanceId: stage2.id,
      objectiveId: 'obj-c3-def-forensic-case',
      submission: { interactionType: 'forensic-case-check' },
    });
    expect(failForensic.validation.verdict).toBe('inconclusive');

    const sampleContent = Buffer.from('halcyon-worker-01 pivot trace', 'utf8');
    const ev = forensics.importEvidence(
      {
        caseId: fCase.id,
        filename: 'halcyon-worker-01.jsonl',
        contentBase64: sampleContent.toString('base64'),
      },
      'test-analyst',
    );
    forensics.evidence.verifyIntegrity(fCase.id, ev.id, 'test-analyst');
    forensics.addFinding(
      {
        caseId: fCase.id,
        title: 'SSRF Key Exposure Verified',
        category: 'credential-exposure',
        severity: 'high',
        confidence: 'high',
        epistemicClass: 'derived-finding',
        statement: 'Worker proxy exposed signing key identifier.',
        supportingEvidenceIds: [ev.id],
      },
      'test-analyst',
    );

    const passForensic = missions.submitChallenge({
      instanceId: stage2.id,
      objectiveId: 'obj-c3-def-forensic-case',
      submission: {
        interactionType: 'forensic-case-check',
        caseId: fCase.id,
      },
    });
    expect(passForensic.validation.verdict).toBe('verified');

    const obj1 = missions.submitChallenge({
      instanceId: stage2.id,
      objectiveId: 'obj-c3-def-pivot',
      submission: {
        interactionType: 'structured-fields',
        values: {
          targetIp: '172.31.30.20',
          leakedKeyId: 'HALCYON_TELEMETRY_SIGNING_V2',
        },
      },
    });
    expect(obj1.validation.verdict).toBe('verified');
    expect(obj1.instance.state).toBe('completed');

    // Verify campaign_progress_links recorded completion & listCampaigns() reports accurate progress
    const campaigns = missions.listCampaigns();
    expect(campaigns).toHaveLength(4);
    const camp3 = campaigns.find((c) => c.id === 'campaign-corporate-shadow')!;
    expect(camp3.completedStages).toBe(1);
    const links = database
      .getConnection()
      .prepare('SELECT * FROM campaign_progress_links WHERE campaign_id = ?')
      .all('campaign-corporate-shadow') as Array<{
      mission_id: string;
      stage_order: number;
      evidence_source_mode: string;
    }>;
    expect(
      links.some(
        (l) =>
          l.mission_id === 'mission-campaign-corporate-shadow-def' &&
          l.stage_order === 2 &&
          l.evidence_source_mode === 'controlled-dataset',
      ),
    ).toBe(true);
  });
});
