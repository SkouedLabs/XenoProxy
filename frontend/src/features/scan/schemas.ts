/**
 * Client-side validation of the scan form.
 *
 * These bounds mirror the Pydantic schema on the backend, which remains the
 * authority: this schema exists to tell the analyst what is wrong before a
 * request is sent, never to replace the server-side check.
 */

import { z } from 'zod';
import { fill, strings } from '@/lib/i18n';

export const MAX_OBSERVABLE_LENGTH = 2048;
export const MAX_ANALYZERS = 30;
export const MAX_CONNECTORS = 10;
export const MAX_PIVOTS = 10;
export const MAX_TAGS = 20;

export const scanFormSchema = z
  .object({
    observable: z
      .string()
      .min(1, strings.scanSchemas.anObservableIsRequired)
      .max(
        MAX_OBSERVABLE_LENGTH,
        fill(strings.scanSchemas.theObservableCannotExceed, {
          maxobservablelength: MAX_OBSERVABLE_LENGTH,
        }),
      )
      .refine(
        // The rule exists to catch a control character written into a pattern
        // by accident. Here the pattern is the check: the point is to refuse an
        // observable that carries one, so it has to name the range.
        // eslint-disable-next-line no-control-regex
        (value) => !/[\u0000-\u001f]/.test(value),
        strings.scanSchemas.theObservableContainsControl,
      ),
    analyzers: z
      .array(z.string().min(1).max(64))
      .max(
        MAX_ANALYZERS,
        fill(strings.scanSchemas.aJobCannotRunMoreThanMaxanalyzers, {
          maxanalyzers: MAX_ANALYZERS,
        }),
      ),
    connectors: z
      .array(z.string().min(1).max(64))
      .max(
        MAX_CONNECTORS,
        fill(strings.scanSchemas.aJobCannotRunMoreThanMaxconnectors, {
          maxconnectors: MAX_CONNECTORS,
        }),
      ),
    pivots: z
      .array(z.string().min(1).max(64))
      .max(
        MAX_PIVOTS,
        fill(strings.scanSchemas.aJobCannotRunMoreThanMaxpivotsPivots, { maxpivots: MAX_PIVOTS }),
      ),
    playbook: z.string().min(1).max(128).nullable(),
    tags: z
      .array(z.string().min(1).max(64))
      .max(
        MAX_TAGS,
        fill(strings.scanSchemas.aJobCannotCarryMoreThanMaxtagsTags, { maxtags: MAX_TAGS }),
      ),
    force_rescan: z.boolean(),
    through_proxy: z.boolean(),
    proxy_profiles: z.array(z.string().min(1).max(64)).max(20),
    tlp: z.enum(['clear', 'green', 'amber', 'red']).optional(),
  })
  .refine((value) => value.analyzers.length > 0 || value.playbook !== null, {
    message: strings.scanSchemas.selectAtLeastOneAnalyzerOrAPlaybook,
    path: ['analyzers'],
  })
  .refine(
    // Connectors publish a verdict and pivots read an analysis, so neither can
    // be the whole of a job. The backend refuses this too; saying so here keeps
    // the analyst from discovering it only after submitting.
    (value) =>
      value.analyzers.length > 0 ||
      value.playbook !== null ||
      (value.connectors.length === 0 && value.pivots.length === 0),
    {
      message: strings.scanSchemas.connectorsAndPivotsActOnAnAnalysis,
      path: ['analyzers'],
    },
  );

export type ScanFormValues = z.infer<typeof scanFormSchema>;

/** Return the first message per field, ready to render under the input. */
export function fieldErrors(result: z.ZodSafeParseResult<ScanFormValues>): Record<string, string> {
  if (result.success) return {};
  const errors: Record<string, string> = {};
  for (const issue of result.error.issues) {
    const key = issue.path.join('.') || 'form';
    if (!errors[key]) errors[key] = issue.message;
  }
  return errors;
}

export function parseTags(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(',')
        .map((tag) => tag.trim().toLowerCase())
        .filter(Boolean)
        .map((tag) => tag.slice(0, 64)),
    ),
  );
}
