import type { ReactNode } from 'react';

export interface PanelProps {
  readonly title?: string;
  readonly description?: string;
  readonly actions?: ReactNode;
  readonly children: ReactNode;
  readonly className?: string;
  readonly padded?: boolean;
}

/**
 * Single-elevation structural panel separated by a hairline border.
 * Avoid nesting Panels inside Panels; use spacing and hairline dividers internally.
 */
export function Panel({
  title,
  description,
  actions,
  children,
  className = '',
  padded = true,
}: PanelProps) {
  return (
    <section
      className={`rounded-lg border border-border-subtle bg-surface ${className}`}
    >
      {(title || actions) && (
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle px-5 py-4">
          <div className="min-w-0">
            {title && (
              <h2 className="text-sm font-semibold text-text-primary">{title}</h2>
            )}
            {description && (
              <p className="mt-1 text-xs text-text-secondary leading-relaxed max-w-2xl">
                {description}
              </p>
            )}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </div>
      )}
      <div className={padded ? 'p-5' : ''}>{children}</div>
    </section>
  );
}
