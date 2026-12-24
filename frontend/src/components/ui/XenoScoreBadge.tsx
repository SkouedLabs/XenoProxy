/** The Xeno-Score as a chip: "Xeno-Score 67 / 100 · Malicious", with the sources in a tooltip. */

import { Gauge } from 'lucide-react';

import { Badge } from '@/components/ui';
import { fill, rich, strings } from '@/lib/i18n';
import type { Verdict, XenoScore } from '@/lib/types';

const TONE: Record<Verdict, 'success' | 'warning' | 'danger' | 'neutral'> = {
  clean: 'success',
  suspicious: 'warning',
  malicious: 'danger',
  unknown: 'neutral',
};

const LABEL: Record<Verdict, string> = strings.verdict;

function describe(score: XenoScore): string {
  const lines = [
    score.score === null
      ? strings.xenoScoreBadge.noAnalyzerGaveADefiniteVerdictSo
      : fill(strings.xenoScoreBadge.noisyOrOverSourcesscoredOf, {
          sourcesscored: score.sources_scored,
          sourcesconsidered: score.sources_considered,
        }),
  ];
  if (score.confidence_score !== undefined) {
    lines.push(
      fill(strings.xenoScoreBadge.confidenceConfidencescoreHowMuchOf, {
        confidencescore: score.confidence_score,
      }),
    );
  }
  if (score.score !== null && score.band === 'unknown') {
    lines.push(
      fill(strings.xenoScoreBadge.fewerThanMinsourcesSourcesAnswered, {
        minsources: score.min_sources,
      }),
    );
  }
  for (const entry of score.contributions) {
    lines.push(
      fill(strings.xenoScoreBadge.pluginVerdictWeightWeightPointsPts, {
        plugin: entry.plugin,
        verdict: entry.verdict,
        weight: entry.weight,
        points: entry.points,
      }),
    );
  }
  for (const veto of score.explanation?.vetoes ?? []) {
    if (veto.applied)
      lines.push(
        fill(strings.xenoScoreBadge.vetoKindForcedTheScoreToForcedto, {
          kind: veto.kind,
          forcedto: veto.forced_to,
        }),
      );
  }
  if (score.excluded.length > 0) {
    lines.push(
      fill(strings.xenoScoreBadge.reliability0NotCountedExcluded, {
        excluded: score.excluded.join(', '),
      }),
    );
  }
  lines.push(strings.xenoScoreBadge.aSecondOpinionTheJobVerdictIs);
  return lines.join('\n');
}

export function XenoScoreBadge({ score }: { score: XenoScore | null | undefined }) {
  if (!score || !score.enabled) return null;
  const value = score.score === null ? '—' : `${score.score} / ${score.scale}`;
  return (
    <Badge tone={TONE[score.band]} title={describe(score)}>
      <Gauge className="h-3 w-3" aria-hidden />
      {fill(strings.xenoScoreBadge.xenoScoreValueValue2Value3, {
        value,
        value2: score.score === null ? '' : ` · ${LABEL[score.band]}`,
        value3:
          score.confidence_score === undefined || score.score === null
            ? ''
            : fill(strings.xenoScoreBadge.confidencescoreConfidence, {
                confidencescore: score.confidence_score,
              }),
      })}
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
      title={fill(strings.xenoScoreBadge.xenoScoreScoreScaleLabelASecond, {
        score: score.score,
        scale: score.scale,
        label: LABEL[score.band],
      })}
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
      <summary className="cursor-pointer font-medium">
        {strings.xenoScoreBadge.howThisScoreWasComputed}
      </summary>
      <div className="mt-3 min-w-0 space-y-3 break-words">
        <p className="break-all font-mono text-xs text-muted">{explanation.formula}</p>
        <p>
          {rich(strings.xenoScoreBadge.maliciousScoreValueConfidenceStrong, {
            value: (
              <strong>
                {score.malicious_score === null ? '—' : `${score.malicious_score} / ${score.scale}`}
              </strong>
            ),
            strong: <strong>{explanation.confidence.percent}%</strong>,
            answeredsources: explanation.confidence.answered_sources,
            expectedsources: explanation.confidence.expected_sources,
          })}
        </p>
        {explanation.sources.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-muted">
                <tr>
                  <th className="py-1 pr-3">{strings.common.analyzer}</th>
                  <th className="py-1 pr-3">{strings.common.verdict}</th>
                  <th className="py-1 pr-3">{strings.xenoScoreBadge.initial}</th>
                  <th className="py-1 pr-3">{strings.xenoScoreBadge.age}</th>
                  <th className="py-1 pr-3">{strings.xenoScoreBadge.decay}</th>
                  <th className="py-1 pr-3">{strings.xenoScoreBadge.final}</th>
                  <th className="py-1 pr-3">{strings.xenoScoreBadge.points}</th>
                </tr>
              </thead>
              <tbody>
                {explanation.sources.map((source) => (
                  <tr key={source.plugin} title={source.reason}>
                    <td className="py-1 pr-3">{source.plugin}</td>
                    <td className="py-1 pr-3">{source.verdict ?? source.status}</td>
                    <td className="py-1 pr-3">{pct(source.initial_weight)}</td>
                    <td className="py-1 pr-3">
                      {source.age_days === null
                        ? '—'
                        : fill(strings.xenoScoreBadge.agedaysD, {
                            agedays: Math.round(source.age_days),
                          })}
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
                  ? fill(strings.xenoScoreBadge.forcedTheScoreToForcedto, {
                      forcedto: veto.forced_to,
                    })
                  : strings.xenoScoreBadge.matchedButWasNotApplied}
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
