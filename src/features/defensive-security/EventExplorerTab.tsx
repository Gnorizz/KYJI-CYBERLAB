import { useState } from 'react';
import { Bookmark, Search } from 'lucide-react';
import type {
  EventCategory,
  EventSeverity,
  EventTrustClassification,
  SecurityEvent,
} from '@shared/contracts/defensive';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';

export interface EventExplorerTabProps {
  readonly state: DesktopState;
  readonly selectedLabId: string;
}

const SEVERITY_TONE: Record<EventSeverity, string> = {
  info: 'text-text-muted',
  low: 'text-text-secondary',
  medium: 'text-status-scheduled',
  high: 'text-status-unavailable',
  critical: 'text-status-unavailable font-semibold',
};

const CATEGORIES: readonly EventCategory[] = [
  'authentication',
  'privilege-escalation',
  'network-connection',
  'dns-query',
  'http-request',
  'web-attack-indicator',
  'process-activity',
  'service-state',
  'operational-telemetry',
  'audit-event',
  'other',
];

export function EventExplorerTab({ state, selectedLabId }: EventExplorerTabProps) {
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<EventCategory | ''>('');
  const [severity, setSeverity] = useState<EventSeverity | ''>('');
  const [trust, setTrust] = useState<EventTrustClassification | ''>('');
  const [pinnedOnly, setPinnedOnly] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  const page = state.securityEventsPage;

  const runSearch = async (offset = 0) => {
    await state.querySecurityEvents({
      ...(selectedLabId ? { labId: selectedLabId } : {}),
      ...(search.trim() ? { search: search.trim() } : {}),
      ...(category ? { category } : {}),
      ...(severity ? { severity } : {}),
      ...(trust ? { trustClassification: trust } : {}),
      ...(pinnedOnly ? { pinnedOnly: true } : {}),
      limit: 50,
      offset,
    });
  };

  return (
    <div className="space-y-6">
      <Panel
        title="Normalized Security Event Search"
        description="Search bounded normalized events persisted in SQLite. Secret tokens and credentials are redacted prior to hashing and storage."
      >
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search message, IP, user, HTTP path, or DNS query..."
            aria-label="Search security events"
            className="min-w-[220px] flex-1 rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
          />
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value as EventCategory | '')}
            aria-label="Filter by category"
            className="rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
          >
            <option value="">All categories</option>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value as EventSeverity | '')}
            aria-label="Filter by severity"
            className="rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
          >
            <option value="">All severities</option>
            <option value="info">info</option>
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
            <option value="critical">critical</option>
          </select>
          <select
            value={trust}
            onChange={(e) => setTrust(e.target.value as EventTrustClassification | '')}
            aria-label="Filter by trust classification"
            className="rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
          >
            <option value="">All trust classes</option>
            <option value="real-lab-telemetry">real-lab-telemetry</option>
            <option value="kyji-tool-observation">kyji-tool-observation</option>
            <option value="kyji-audit-record">kyji-audit-record</option>
            <option value="controlled-fixture">controlled-fixture</option>
          </select>
          <label className="inline-flex items-center gap-1.5 text-text-secondary whitespace-nowrap">
            <input
              type="checkbox"
              checked={pinnedOnly}
              onChange={(e) => setPinnedOnly(e.target.checked)}
            />
            <span>Pinned only</span>
          </label>
          <Button variant="primary" size="sm" onClick={() => void runSearch(0)}>
            <Search className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Filter events</span>
          </Button>
        </div>
      </Panel>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Panel
          title={`Security Events (${page?.totalCount ?? 0})`}
          description="Select a row to inspect structured attributes, SHA-256 hash, and redacted excerpt."
          className="xl:col-span-2"
          padded={false}
          actions={
            page && page.totalCount > page.limit ? (
              <div className="flex items-center gap-2 text-xs">
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={page.offset === 0}
                  onClick={() => void runSearch(Math.max(0, page.offset - page.limit))}
                >
                  Previous
                </Button>
                <span className="font-mono tabular-nums text-text-muted">
                  {page.offset + 1}–{Math.min(page.offset + page.limit, page.totalCount)} of{' '}
                  {page.totalCount}
                </span>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={!page.hasMore}
                  onClick={() => void runSearch(page.offset + page.limit)}
                >
                  Next
                </Button>
              </div>
            ) : undefined
          }
        >
          {!page || page.items.length === 0 ? (
            <p className="px-5 py-6 text-xs text-text-muted">
              No normalized security events match the active scope or filters. Load a controlled
              fixture pack or collect telemetry in Security Overview.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                    <th className="px-4 py-2.5">Timestamp</th>
                    <th className="px-4 py-2.5">Sev</th>
                    <th className="px-4 py-2.5">Category / Source</th>
                    <th className="px-4 py-2.5">Summary</th>
                    <th className="px-4 py-2.5 text-right">Pin</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle text-xs">
                  {page.items.map((ev) => (
                    <tr
                      key={ev.id}
                      onClick={() => setSelectedEvent(ev)}
                      className={`cursor-pointer transition-colors ${
                        selectedEvent?.id === ev.id
                          ? 'bg-surface-elevated'
                          : 'hover:bg-surface-elevated/40'
                      }`}
                    >
                      <td className="px-4 py-2.5 font-mono tabular-nums text-text-muted whitespace-nowrap">
                        {formatTimestamp(ev.eventTimestamp)}
                        {!ev.timestampValid && (
                          <div className="text-[10px] text-status-scheduled">fallback-ts</div>
                        )}
                      </td>
                      <td className={`px-4 py-2.5 font-mono whitespace-nowrap ${SEVERITY_TONE[ev.severity]}`}>
                        {ev.severity}
                      </td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <div className="font-mono text-text-primary">{ev.category}</div>
                        <div className="font-mono text-[11px] text-text-muted">
                          {ev.sourceType} · {ev.trustClassification}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-text-secondary max-w-md">
                        <div className="truncate">{ev.message}</div>
                        <div className="font-mono text-[11px] text-text-muted truncate">
                          {[
                            ev.actorUser ? `user=${ev.actorUser}` : null,
                            ev.sourceIp ? `src=${ev.sourceIp}` : null,
                            ev.destinationIp ? `dst=${ev.destinationIp}` : null,
                            ev.destinationPort ? `port=${ev.destinationPort}` : null,
                            ev.httpPath ? `path=${ev.httpPath}` : null,
                            ev.dnsQuery ? `dns=${ev.dnsQuery}` : null,
                          ]
                            .filter(Boolean)
                            .join(' · ') || ev.sourceRef}
                        </div>
                      </td>
                      <td
                        className="px-4 py-2.5 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Button
                          variant={ev.pinnedForInvestigation ? 'primary' : 'ghost'}
                          size="sm"
                          disabled={state.busyAction === `defensive:pin:${ev.id}`}
                          onClick={() =>
                            void state
                              .pinSecurityEvent({
                                eventId: ev.id,
                                pinned: !ev.pinnedForInvestigation,
                              })
                              .then((updated) => {
                                if (updated && selectedEvent?.id === updated.id) {
                                  setSelectedEvent(updated);
                                }
                              })
                          }
                        >
                          <Bookmark className="h-3 w-3" aria-hidden="true" />
                          <span>{ev.pinnedForInvestigation ? 'Pinned' : 'Pin'}</span>
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel
          title="Event Inspector"
          description="Structured fields, cryptographic hashes, and quick investigation linking."
        >
          {!selectedEvent ? (
            <p className="text-xs text-text-muted">
              Select any normalized event row to inspect its redacted raw excerpt and hash
              provenance.
            </p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="font-mono text-[11px] text-text-muted break-all">
                {selectedEvent.id} · {selectedEvent.trustClassification}
                {selectedEvent.redacted ? ' · secret-redacted' : ''}
              </div>
              <div className="font-medium text-text-primary">{selectedEvent.message}</div>
              <div className="space-y-1 font-mono text-[11px] text-text-secondary">
                <div>sourceRef: {selectedEvent.sourceRef}</div>
                <div>
                  entities: user={selectedEvent.actorUser ?? '-'} · src={selectedEvent.sourceIp ?? '-'} ·
                  dst={selectedEvent.destinationIp ?? '-'}:{selectedEvent.destinationPort ?? '-'}
                </div>
                {selectedEvent.httpMethod && (
                  <div>
                    http: {selectedEvent.httpMethod} {selectedEvent.httpPath ?? ''} (
                    {selectedEvent.httpStatus ?? '-'})
                  </div>
                )}
                {selectedEvent.dnsQuery && <div>dns: {selectedEvent.dnsQuery}</div>}
                <div className="break-all text-text-muted">
                  sha256: {selectedEvent.contentHash}
                </div>
              </div>
              <div>
                <div className="mb-1 text-text-muted">Redacted Raw Excerpt</div>
                <pre className="max-h-48 overflow-auto rounded-md border border-border-subtle bg-surface-elevated p-3 font-mono text-[11px] text-text-primary whitespace-pre-wrap break-all">
                  {selectedEvent.rawExcerpt}
                </pre>
              </div>
              <div className="flex flex-wrap gap-2 pt-1">
                {state.activeInvestigation &&
                  (!state.activeInvestigation.labId ||
                    !selectedEvent.labId ||
                    state.activeInvestigation.labId === selectedEvent.labId) && (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={state.busyAction !== null}
                      onClick={() =>
                        void state.linkInvestigationItem({
                          investigationId: state.activeInvestigation!.id,
                          eventId: selectedEvent.id,
                        })
                      }
                    >
                      Link to active investigation
                    </Button>
                  )}
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={state.busyAction !== null}
                  onClick={() =>
                    void state.createInvestigation({
                      labId: selectedEvent.labId,
                      title: `Investigate: ${selectedEvent.category} (${selectedEvent.sourceIp ?? selectedEvent.sourceType})`,
                      severity: selectedEvent.severity,
                      initialEventIds: [selectedEvent.id],
                    })
                  }
                >
                  Open new investigation
                </Button>
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
