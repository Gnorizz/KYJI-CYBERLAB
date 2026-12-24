import { AVAILABILITY_LABELS, type FeatureAvailability } from '@shared/contracts/workspaces';

const AVAILABILITY_TEXT_CLASS: Record<FeatureAvailability, string> = {
  available: 'text-status-ready',
  scheduled: 'text-status-scheduled',
  unavailable: 'text-status-unavailable',
  'not-implemented': 'text-status-unimplemented',
};

export interface StatusTextProps {
  readonly availability: FeatureAvailability;
  readonly labelOverride?: string;
  readonly className?: string;
}

/**
 * Unboxed semantic status text (zero pill badges, zero decorative pulsing dots).
 * Always conveys state through an explicit text label rather than color alone.
 */
export function StatusText({ availability, labelOverride, className = '' }: StatusTextProps) {
  return (
    <span
      className={`text-xs font-medium whitespace-nowrap shrink-0 ${AVAILABILITY_TEXT_CLASS[availability]} ${className}`}
    >
      {labelOverride ?? AVAILABILITY_LABELS[availability]}
    </span>
  );
}

export interface KeyValueRowProps {
  readonly label: string;
  readonly value: string;
  readonly mono?: boolean;
  readonly tone?: 'default' | 'ready' | 'warn' | 'error' | 'muted';
}

const VALUE_TONE_CLASS: Record<NonNullable<KeyValueRowProps['tone']>, string> = {
  default: 'text-text-primary',
  ready: 'text-status-ready',
  warn: 'text-status-scheduled',
  error: 'text-status-unavailable',
  muted: 'text-text-secondary',
};

export function KeyValueRow({ label, value, mono = false, tone = 'default' }: KeyValueRowProps) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-2.5 border-b border-border-subtle last:border-b-0">
      <dt className="text-xs text-text-secondary shrink-0">{label}</dt>
      <dd
        className={`text-xs text-right tabular-nums break-words min-w-0 ${
          mono ? 'font-mono' : 'font-medium'
        } ${VALUE_TONE_CLASS[tone]}`}
      >
        {value}
      </dd>
    </div>
  );
}
