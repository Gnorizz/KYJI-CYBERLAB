export type WorkspaceId =
  | 'command-centre'
  | 'lab-manager'
  | 'offensive-security'
  | 'defensive-security'
  | 'network-analysis'
  | 'digital-forensics'
  | 'academy'
  | 'ai-assistant'
  | 'reports-research';

export type FeatureAvailability =
  | 'available'
  | 'scheduled'
  | 'unavailable'
  | 'not-implemented';

export interface WorkspaceDefinition {
  readonly id: WorkspaceId;
  readonly label: string;
  readonly shortLabel: string;
  readonly group: 'core' | 'operations' | 'learning' | 'analysis';
  readonly availability: FeatureAvailability;
  readonly targetPhase: number;
  readonly summary: string;
  readonly prerequisiteNote: string;
}

export const WORKSPACE_DEFINITIONS: readonly WorkspaceDefinition[] = [
  {
    id: 'command-centre',
    label: 'Command Centre',
    shortLabel: 'Command Centre',
    group: 'core',
    availability: 'available',
    targetPhase: 1,
    summary: 'Desktop foundation readiness, local database status, workspace directory, and application preferences.',
    prerequisiteNote: 'Active in Phase 1. Operational lab metrics and mission feeds will appear only when Phases 3–4 are implemented.',
  },
  {
    id: 'lab-manager',
    label: 'Lab Manager',
    shortLabel: 'Lab Manager',
    group: 'core',
    availability: 'available',
    targetPhase: 3,
    summary: 'Create, inspect, start, stop, restart, reconcile, and remove isolated laboratory environments with approval-gated lifecycle controls.',
    prerequisiteNote: 'Active in Phase 3 (Cyber Range Engine). Real container execution requires a local Docker Engine/Desktop installation; unavailable states are reported honestly.',
  },
  {
    id: 'offensive-security',
    label: 'Offensive Security',
    shortLabel: 'Offensive',
    group: 'operations',
    availability: 'available',
    targetPhase: 5,
    summary: 'Approval-gated network discovery, service enumeration, HTTP/DNS inspection, safe web security checks, and isolated lab sessions.',
    prerequisiteNote: 'Active in Phase 5 (First Real Operations). Real execution requires a running, owned, isolated Docker lab target; unavailable states are reported honestly.',
  },
  {
    id: 'defensive-security',
    label: 'Defensive Security',
    shortLabel: 'Defensive',
    group: 'operations',
    availability: 'available',
    targetPhase: 6,
    summary: 'Lab-scoped telemetry collection, event normalization & search, deterministic detection rules, alert triage, incident investigations, and approval-gated response.',
    prerequisiteNote: 'Active in Phase 6 (Defensive Security). Live container telemetry requires a running owned isolated Docker lab; controlled fixture packs and KYJI telemetry remain available offline.',
  },
  {
    id: 'network-analysis',
    label: 'Network Analysis',
    shortLabel: 'Network',
    group: 'operations',
    availability: 'available',
    targetPhase: 5,
    summary: 'Isolated lab topology visibility, discovered hosts, observed services, and real discovery/enumeration results from SQLite.',
    prerequisiteNote: 'Active in Phases 5–8. Packet capture and PCAP analysis are available inside the Digital Forensics workspace.',
  },
  {
    id: 'digital-forensics',
    label: 'Digital Forensics',
    shortLabel: 'Forensics',
    group: 'analysis',
    availability: 'available',
    targetPhase: 8,
    summary: 'Evidence acquisition, cryptographic preservation, file and PCAP network analysis, IOC correlation, cross-host timelines, and investigation casework.',
    prerequisiteNote: 'Active in Phase 8 (Intelligence & Forensics). Live container acquisition requires a running, owned, isolated Docker lab; artefact and capture analysis operate locally without internet access.',
  },
  {
    id: 'academy',
    label: 'Academy',
    shortLabel: 'Academy',
    group: 'learning',
    availability: 'available',
    targetPhase: 9,
    summary: 'Structured cybersecurity learning paths, rich lessons, graded course assessments, expanded missions, Adversary–Defender campaigns, and mission authoring studio.',
    prerequisiteNote: 'Active in Phase 9 (Academy & Content Expansion). Interactive lessons, offline missions, and authoring operate standalone; live docker-lab stages require Docker.',
  },
  {
    id: 'ai-assistant',
    label: 'AI Security Assistant',
    shortLabel: 'AI Assistant',
    group: 'learning',
    availability: 'available',
    targetPhase: 8,
    summary: 'Advisory-only context assistant and evidence-grounded drafting using Gemini or optional local Ollama with redaction and approval-gated action proposals.',
    prerequisiteNote: 'Active in Phase 8 (Intelligence Engine). Cloud Gemini calls require a main-process credential; local Ollama is optional and fails closed without blocking offline workspaces.',
  },
  {
    id: 'reports-research',
    label: 'Reports & Research',
    shortLabel: 'Reports',
    group: 'analysis',
    availability: 'available',
    targetPhase: 8,
    summary: 'Structured investigation reports grounded in verified evidence hashes, timelines, IOCs, findings, and exportable JSON/PDF dossiers.',
    prerequisiteNote: 'Active in Phase 8 (Intelligence & Forensics). Exports redact detected credentials and separate confirmed observations from analyst interpretations.',
  },
] as const;

export const AVAILABILITY_LABELS: Record<FeatureAvailability, string> = {
  available: 'Available',
  scheduled: 'Scheduled',
  unavailable: 'Unavailable',
  'not-implemented': 'Not implemented',
};

export function getWorkspaceDefinition(id: WorkspaceId): WorkspaceDefinition {
  const found = WORKSPACE_DEFINITIONS.find((ws) => ws.id === id);
  if (!found) {
    throw new Error(`Unknown workspace identifier: ${id}`);
  }
  return found;
}
