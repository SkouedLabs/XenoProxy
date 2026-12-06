/**
 * A legal banner: an administrator's notice shown at the top of a page.
 *
 * The text is written by an administrator and shown as plain text only: line
 * breaks are kept, markup is never interpreted. It is informational and never
 * blocks the page below it.
 */

import { Info, ShieldAlert, TriangleAlert, type LucideIcon } from 'lucide-react';

import { cn } from '@/lib/cn';
import type { LegalTone } from '@/lib/types';

const TONES: Record<LegalTone, { box: string; icon: string; Icon: LucideIcon }> = {
  info: { box: 'border-info-border bg-info-soft', icon: 'text-info', Icon: Info },
  warning: {
    box: 'border-warning-border bg-warning-soft',
    icon: 'text-warning',
    Icon: TriangleAlert,
  },
  danger: { box: 'border-danger-border bg-danger-soft', icon: 'text-danger', Icon: ShieldAlert },
};

export function LegalBanner({
  tone,
  title,
  body,
  className,
}: {
  tone: LegalTone;
  title: string;
  body: string;
  className?: string;
}) {
  const style = TONES[tone] ?? TONES.info;
  const { Icon } = style;
  if (!body.trim()) return null;

  return (
    <section
      aria-label={title || 'Notice'}
      className={cn(
        'mb-6 flex gap-3 rounded-xl border px-4 py-3.5 text-sm shadow-sm',
        style.box,
        className,
      )}
    >
      <Icon className={cn('mt-0.5 h-5 w-5 shrink-0', style.icon)} aria-hidden />
      <div className="min-w-0 flex-1">
        {title ? <p className="font-semibold text-text">{title}</p> : null}
        <p
          className={cn(
            'whitespace-pre-line break-words leading-relaxed text-muted',
            title ? 'mt-1' : '',
          )}
        >
          {body}
        </p>
      </div>
    </section>
  );
}
