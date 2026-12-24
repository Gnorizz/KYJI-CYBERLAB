import type { MigrationDefinition } from '../schema/types';

/**
 * Migration 006 — Phase 5.1 Operational Security Remediation & Truthful Discovery.
 *
 * Strictly additive: preserves all Phase 1–5 tables and existing rows.
 * - Adds `probe_outcome` column to `discovered_hosts` so network discovery
 *   never collapses no-ICMP-response / timed-out / probe-error / dependency-missing
 *   into a misleading "confirmed offline" status.
 * - Backfills existing rows honestly (`icmp-response-received` when `reachable = 1`,
 *   otherwise `no-icmp-response`).
 */
export const migration006Phase51Remediation: MigrationDefinition = {
  version: 6,
  name: 'phase5_1_remediation',
  description:
    'Adds probe_outcome tracking to discovered_hosts for honest ICMP discovery confidence reporting.',
  destructive: false,
  up(db) {
    db.exec(`
      ALTER TABLE discovered_hosts
        ADD COLUMN probe_outcome TEXT NOT NULL DEFAULT 'no-icmp-response'
        CHECK (probe_outcome IN (
          'icmp-response-received',
          'no-icmp-response',
          'probe-timed-out',
          'probe-dependency-missing',
          'probe-execution-failed'
        ));

      UPDATE discovered_hosts
         SET probe_outcome = CASE
           WHEN reachable = 1 THEN 'icmp-response-received'
           ELSE 'no-icmp-response'
         END;
    `);
  },
};
