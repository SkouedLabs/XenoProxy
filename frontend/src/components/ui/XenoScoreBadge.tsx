/** The Xeno-Score as a chip: "Xeno-Score 67 / 100 · Malicious", with the sources in a tooltip. */

import { Gauge } from 'lucide-react';

import { Badge } from '@/components/ui';
import type { Verdict, XenoScore } from '@/lib/types';

const TONE: Record<Verdict, 'success' | 'warning' | 'danger' | 'neutral'> = {
  clean: 'success',
  suspicious: 'warning',
  malicious: 'danger',
  unknown: 'neutral',
};

const LABEL: Record<Verdict, string> = {
  clean: 'Clean',
  suspicious: 'Suspicious',
  malicious: 'Malicious',
  unknown: 'Unknown',
};

function describe(score: XenoScore): string {
  const lines = [
    score.score === null
      ? 'No analyzer gave a definite verdict, so there is no score.'
      : `Noisy-OR over ${score.sources_scored} of ${score.sources_considered} analyzers.`,
  ];
  if (score.confidence_score !== undefined) {
    lines.push(
      `Confidence ${score.confidence_score}%: how much of the expected coverage answered.`,
    );
  }
  if (score.score !== null && score.band === 'unknown') {
    lines.push(`Fewer than ${score.min_sources} sources answered: the band stays Unknown.`);
  }
  for (const entry of score.contributions) {
    lines.push(`${entry.plugin}: ${entry.verdict}, weight ${entry.weight}, ${entry.points} pts`);
  }
  for (const veto of score.explanation?.vetoes ?? []) {
    if (veto.applied) lines.push(`Veto ${veto.kind} forced the score to ${veto.forced_to}.`);
  }
  if (score.excluded.length > 0) {
    lines.push(`Reliability 0, not counted: ${score.excluded.join(', ')}`);
  }
  lines.push('A second opinion: the job verdict is unchanged.');
  return lines.join('\n');
}

export function XenoScoreBadge({ score }: { score: XenoScore | null | undefined }) {
  if (!score || !score.enabled) return null;
  const value = score.score === null ? '—' : `${score.score} / ${score.scale}`;
  return (
    <Badge tone={TONE[score.band]} title={describe(score)}>
      <Gauge className="h-3 w-3" aria-hidden />
      Xeno-Score {value}
      {score.score === null ? '' : ` · ${LABEL[score.band]}`}
      {score.confidence_score === undefined || score.score === null
        ? ''
        : ` · ${score.confidence_score}% confidence`}
    </Badge>
  );
}

/** What a list row carries: the number and its band, without the per-source detail. */
export interface XenoScoreBrief {
  score: number | null;
  band: Verdict;
  scale: number;
}

/** A small "Gauge 67" chip for tables and lists; the band is the colour and the tooltip. */
export function XenoScoreChip({ score }: { score: XenoScoreBrief | null | undefined }) {
  if (!score || score.score === null) return null;
  return (
    <Badge
      tone={TONE[score.band]}
      title={`Xeno-Score ${score.score} / ${score.scale} · ${LABEL[score.band]}
A second opinion: the job verdict is unchanged.`}
    >
      <Gauge className="h-3 w-3" aria-hidden />
      {score.score}
    </Badge>
  );
}

/** The working behind the score: formula, per-analyzer weights, vetoes and the audit trail. */
export function XenoScoreExplanationPanel({ score }: { score: XenoScore | null | undefined }) {
  const explanation = score?.explanation;
  if (!score || !score.enabled || !explanation) return null;
  const pct = (value: number) => `${Math.round(value * 100)}%`;
  return (
    <details className="mt-3 w-full min-w-0 max-w-full rounded-md border border-border bg-surface px-3 py-2 text-sm">
      <summary className="cursor-pointer font-medium">How this score was computed</summary>
      <div className="mt-3 min-w-0 space-y-3 break-words">
        <p className="break-all font-mono text-xs text-muted">{explanation.formula}</p>
        <p>
          Malicious score{' '}
          <strong>
            {score.malicious_score === null ? '—' : `${score.malicious_score} / ${score.scale}`}
          </strong>
          {' · '}Confidence <strong>{explanation.confidence.percent}%</strong> (
          {explanation.confidence.answered_sources} of {explanation.confidence.expected_sources}{' '}
          expected analyzers answered)
        </p>
        {explanation.sources.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-muted">
                <tr>
                  <th className="py-1 pr-3">Analyzer</th>
                  <th className="py-1 pr-3">Verdict</th>
                  <th className="py-1 pr-3">Initial</th>
                  <th className="py-1 pr-3">Age</th>
                  <th className="py-1 pr-3">Decay</th>
                  <th className="py-1 pr-3">Final</th>
                  <th className="py-1 pr-3">Points</th>
                </tr>
              </thead>
              <tbody>
                {explanation.sources.map((source) => (
                  <tr key={source.plugin} title={source.reason}>
                    <td className="py-1 pr-3">{source.plugin}</td>
                    <td className="py-1 pr-3">{source.verdict ?? source.status}</td>
                    <td className="py-1 pr-3">{pct(source.initial_weight)}</td>
                    <td className="py-1 pr-3">
                      {source.age_days === null ? '—' : `${Math.round(source.age_days)} d`}
                    </td>
                    <td className="py-1 pr-3">{source.decay_factor.toFixed(2)}</td>
                    <td className="py-1 pr-3">{pct(source.final_weight)}</td>
                    <td className="py-1 pr-3">{source.counted ? source.points.toFixed(1) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {explanation.vetoes.length > 0 && (
          <ul className="list-disc space-y-1 pl-5 text-xs">
            {explanation.vetoes.map((veto) => (
              <li key={`${veto.kind}-${veto.matched ?? ''}`}>
                <strong>{veto.kind}</strong>
                {veto.applied
                  ? ` forced the score to ${veto.forced_to}`
                  : ' matched but was not applied'}
                : {veto.reason}
              </li>
            ))}
          </ul>
        )}
        <ol className="list-decimal space-y-0.5 pl-5 text-xs text-muted">
          {explanation.audit_trail.map((line, index) => (
            <li key={index}>{line}</li>
          ))}
        </ol>
        <p className="text-xs text-muted">{explanation.verdict_note}</p>
      </div>
    </details>
  );
}
