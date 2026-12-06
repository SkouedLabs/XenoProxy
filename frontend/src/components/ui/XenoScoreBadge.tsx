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
      : `Weighted over ${score.sources_scored} of ${score.sources_considered} analyzers.`,
  ];
  if (score.score !== null && score.band === 'unknown') {
    lines.push(`Fewer than ${score.min_sources} sources answered: the band stays Unknown.`);
  }
  for (const entry of score.contributions) {
    lines.push(`${entry.plugin}: ${entry.verdict}, weight ${entry.weight}`);
  }
  if (score.excluded.length > 0) lines.push(`Weight 0, not counted: ${score.excluded.join(', ')}`);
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
