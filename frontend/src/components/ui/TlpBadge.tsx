/** A TLP label. It follows the TLP v2.0 colours: coloured text on a dark ground. */

import clsx from 'clsx';

import type { Tlp } from '@/lib/types';
import { strings } from '@/lib/i18n';

const STYLES: Record<Tlp, string> = {
  red: 'border-[#ff2b2b]/60 bg-black text-[#ff2b2b]',
  amber: 'border-[#ffc000]/60 bg-black text-[#ffc000]',
  green: 'border-[#33ff00]/60 bg-black text-[#33ff00]',
  clear: 'border-white/40 bg-black text-white',
};

const MEANING: Record<Tlp, string> = {
  red: strings.tlpBadge.namedRecipientsOnlyNothingLeavesThe,
  amber: strings.tlpBadge.limitedDisclosureSourcesThatRetainOr,
  green: strings.tlpBadge.communitySharingSourcesThatPublish,
  clear: strings.tlpBadge.noRestriction,
};

export function TlpBadge({
  tlp,
  prefix = 'TLP:',
  className,
  title,
}: {
  tlp: Tlp;
  prefix?: string;
  className?: string;
  title?: string;
}) {
  return (
    <span
      title={title ?? MEANING[tlp]}
      className={clsx(
        'inline-flex shrink-0 items-center whitespace-nowrap rounded-md border px-2 py-0.5',
        'font-mono text-[11px] font-bold uppercase tracking-wide',
        STYLES[tlp],
        className,
      )}
    >
      {prefix}
      {tlp}
    </span>
  );
}

export const TLP_LEVELS: Tlp[] = ['clear', 'green', 'amber', 'red'];
