import type { SectionValues } from '@/lib/types';

/** Whether a section form holds something its last saved state does not. */
export function hasSectionChanges(
  draft: SectionValues,
  saved: SectionValues,
  secretNames: ReadonlySet<string>,
  cleared: Record<string, boolean>,
): boolean {
  if (Object.values(cleared).some(Boolean)) return true;
  return Object.keys(draft).some((key) =>
    // A stored secret is never sent back, so any typed value is a change.
    secretNames.has(key)
      ? Boolean(draft[key])
      : JSON.stringify(draft[key]) !== JSON.stringify(saved[key]),
  );
}

/** The draft once saved: typed secrets leave the form. */
export function withoutSecrets(
  draft: SectionValues,
  secretNames: ReadonlySet<string>,
): SectionValues {
  return Object.fromEntries(Object.entries(draft).filter(([key]) => !secretNames.has(key)));
}
