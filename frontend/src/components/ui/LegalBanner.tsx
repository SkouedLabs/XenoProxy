/**
 * A legal banner: an administrator's notice stretched across the top of a page.
 *
 * One line only, cut with an ellipsis when it does not fit (the full text stays
 * in the tooltip). The text may carry bold and links, through the same safe
 * inline renderer as the sign-in notice. It never blocks the page below it.
 */

import { Info, ShieldAlert, TriangleAlert, type LucideIcon } from 'lucide-react';

import { Inline } from '@/components/ui/Markdown';
import { cn } from '@/lib/cn';
import { strings } from '@/lib/i18n';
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
  text,
  className,
}: {
  tone: LegalTone;
  text: string;
  className?: string;
}) {
  const style = TONES[tone] ?? TONES.info;
  const { Icon } = style;
  const line = text.replace(/\s+/g, ' ').trim();
  if (!line) return null;

  return (
    <section
      aria-label={strings.legalBanner.notice}
      title={line}
      className={cn(
        'flex w-full items-center justify-center gap-2 border-b px-4 py-1.5 text-xs font-medium text-text',
        style.box,
        className,
      )}
    >
      <Icon className={cn('h-4 w-4 shrink-0', style.icon)} aria-hidden />
      <p className="min-w-0 truncate whitespace-nowrap" title={line}>
        <Inline text={line} />
      </p>
    </section>
  );
}
