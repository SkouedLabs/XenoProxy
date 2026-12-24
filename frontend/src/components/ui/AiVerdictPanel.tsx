/**
 * The AI second opinion, shown under the aggregated verdict.
 *
 * It only appears when the `ai_assessment` connector was requested for the job,
 * which is an explicit choice on the scan form or in a playbook. The text comes
 * from a language model, so it is rendered as plain text only (never markup),
 * labelled as AI-generated, and it never changes the verdict above it.
 */

import { Sparkles } from 'lucide-react';

import { Badge } from '@/components/ui';
import { VerdictBadge } from '@/components/ui/verdict';
import { fill, strings } from '@/lib/i18n';
import type { PluginReport, Verdict } from '@/lib/types';

const VERDICTS: readonly Verdict[] = ['clean', 'suspicious', 'malicious', 'unknown'];

function asVerdict(value: unknown): Verdict {
  return VERDICTS.includes(value as Verdict) ? (value as Verdict) : 'unknown';
}

function textList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string' && item.trim() !== '')
    : [];
}

const CONFIDENCE_TONE: Record<string, 'success' | 'warning' | 'neutral'> = {
  high: 'success',
  medium: 'warning',
  low: 'neutral',
};

export function AiVerdictPanel({
  report,
  aggregated,
}: {
  report: PluginReport | undefined;
  aggregated: Verdict;
}) {
  if (!report) return null;

  const shell = 'mt-4 rounded-lg border border-border bg-surface p-4 text-sm';
  const title = (
    <div className="flex flex-wrap items-center gap-2">
      <Sparkles className="h-4 w-4 text-primary" aria-hidden />
      <span className="font-medium">{strings.aiVerdictPanel.aiAssessment}</span>
      <Badge tone="primary" title={strings.aiVerdictPanel.writtenByALanguageModelCheckIt}>
        {strings.aiVerdictPanel.aiGenerated}
      </Badge>
    </div>
  );

  if (report.status === 'PENDING' || report.status === 'RUNNING') {
    return (
      <section className={shell} aria-live="polite">
        {title}
        <p className="mt-2 text-muted">
          {strings.aiVerdictPanel.theModelIsReadingTheAnalyzerResults}
        </p>
      </section>
    );
  }

  if (report.status !== 'SUCCESS') {
    return (
      <section className={shell}>
        {title}
        <p className="mt-2 text-muted">
          {report.errors ?? strings.aiVerdictPanel.noAiAssessmentWasProducedForThisJob}
        </p>
      </section>
    );
  }

  const data = report.summary_data;
  const extra = (data.extra ?? {}) as Record<string, unknown>;
  const verdict = asVerdict(data.verdict);
  const confidence =
    (data.tags ?? []).find((tag) => tag.startsWith('ai-confidence-'))?.slice(14) ?? 'unknown';
  const reasoning = typeof extra.reasoning === 'string' ? extra.reasoning : '';
  const findings = textList(extra.key_findings);
  const disagreements = textList(extra.disagreements);
  const agrees = verdict === aggregated;

  return (
    <section className={shell}>
      {title}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <span className="text-xs text-faint">{strings.aiVerdictPanel.theModelsVerdict}</span>
        <VerdictBadge verdict={verdict} />
        <Badge tone={CONFIDENCE_TONE[confidence] ?? 'neutral'}>
          {fill(strings.aiVerdictPanel.confidenceConfidence, { confidence })}
        </Badge>
        <Badge tone={agrees ? 'success' : 'warning'}>
          {agrees
            ? strings.aiVerdictPanel.agreesWithTheVerdictAbove
            : strings.aiVerdictPanel.differsFromTheVerdictAbove}
        </Badge>
      </div>

      {reasoning ? <p className="mt-3 whitespace-pre-line break-words">{reasoning}</p> : null}

      {findings.length > 0 ? (
        <div className="mt-3">
          <p className="text-xs font-medium text-faint">{strings.aiVerdictPanel.keyFindings}</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            {findings.map((item, index) => (
              <li key={index} className="break-words">
                {item}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {disagreements.length > 0 ? (
        <div className="mt-3">
          <p className="text-xs font-medium text-faint">
            {strings.aiVerdictPanel.whereTheAnalyzersDisagree}
          </p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            {disagreements.map((item, index) => (
              <li key={index} className="break-words">
                {item}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <p className="mt-3 text-xs text-muted">
        {strings.aiVerdictPanel.aSecondOpinionFromTheConfiguredModel}
      </p>
    </section>
  );
}
