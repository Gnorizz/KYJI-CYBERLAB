import type { MigrationDefinition } from '../schema/types';
import { migration001InitialFoundation } from './001_initial_foundation';
import { migration002ExecutionIsolation } from './002_execution_isolation';
import { migration003CyberRangeEngine } from './003_cyber_range_engine';
import { migration004MissionEngine } from './004_mission_engine';
import { migration005OperationalTools } from './005_operational_tools';
import { migration006Phase51Remediation } from './006_phase5_1_remediation';
import { migration007DefensiveSecurity } from './007_defensive_security';
import { migration008AdvancedEnvironments } from './008_advanced_environments';
import { migration009IntelligenceForensics } from './009_intelligence_forensics';
import { migration010IntelligenceAi } from './010_intelligence_ai';
import { migration011Phase9AcademyAuthoring } from './011_phase9_academy_authoring';

/**
 * Immutable ordered migration list.
 * Append new migrations in ascending sequential version order.
 */
export const MIGRATIONS: readonly MigrationDefinition[] = [
  migration001InitialFoundation,
  migration002ExecutionIsolation,
  migration003CyberRangeEngine,
  migration004MissionEngine,
  migration005OperationalTools,
  migration006Phase51Remediation,
  migration007DefensiveSecurity,
  migration008AdvancedEnvironments,
  migration009IntelligenceForensics,
  migration010IntelligenceAi,
  migration011Phase9AcademyAuthoring,
];
