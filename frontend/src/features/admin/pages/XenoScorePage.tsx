/** Admin page for the Xeno-Score: the weight of each analyzer, what each verdict is worth,
 * where the bands start, and where the score is shown.
 *
 * The score is a second opinion shown beside the job verdict. It never changes the verdict.
 * Nothing here is saved until Save is pressed; a preview applies the draft to a few sample
 * answers so a change can be judged before it reaches an analyst.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Plus, RotateCcw, Save, Search, Undo2, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, ErrorBanner, Input, Select, Skeleton, Toggle } from '@/components/ui';
import { VERDICT_FILL } from '@/components/ui/verdict';
import { useToast } from '@/components/ui/Toast';
import { ApiError } from '@/lib/api-client';
import type { Verdict, XenoScoreSettings } from '@/lib/types';
import { adminApi } from '../api';
import { settingsApi } from '../settings/api';

const SETTINGS_KEY = ['admin', 'settings'];
const SECTION = 'xeno_score';

const DEFAULTS: XenoScoreSettings = {
  enabled: true,
  show_in_results: true,
  show_in_exports: true,
  points_clean: 0,
  points_suspicious: 50,
  points_malicious: 100,
  default_weight: 10,
  weights: { virustotal: 40, abuseipdb: 20 },
  min_sources: 1,
  suspicious_from: 25,
  malicious_from: 60,
};

const BAND_LABEL: Record<Verdict, string> = {
  unknown: 'Unknown',
  clean: 'Clean',
  suspicious: 'Suspicious',
  malicious: 'Malicious',
};
const BAND_TEXT: Record<Verdict, string> = {
  unknown: 'text-muted',
  clean: 'text-success',
  suspicious: 'text-warning',
  malicious: 'text-danger',
};
const NAME = /^[a-z0-9][a-z0-9_.-]{0,63}$/;

type Answer = Verdict | '';

/** Merge what the server stored over the defaults, tolerating a missing or partial section. */
function normalise(stored: Record<string, unknown> | undefined): XenoScoreSettings {
  const raw = (stored ?? {}) as Partial<XenoScoreSettings>;
  return {
    ...DEFAULTS,
    ...raw,
    weights: { ...(raw.weights ?? DEFAULTS.weights) },
  };
}

function clamp(value: number, min: number, max: number): number {
  if (Number.isNaN(value)) return min;
  return Math.min(max, Math.max(min, value));
}

/** The same rules as the API, so a mistake is shown before the request is sent. */
function problems(cfg: XenoScoreSettings): string[] {
  const found: string[] = [];
  if (
    !(cfg.points_clean <= cfg.points_suspicious && cfg.points_suspicious <= cfg.points_malicious)
  ) {
    found.push('Points must not decrease: Clean ≤ Suspicious ≤ Malicious.');
  }
  if (cfg.suspicious_from > cfg.malicious_from) {
    found.push('The Suspicious band must start at or below the Malicious band.');
  }
  for (const name of Object.keys(cfg.weights)) {
    if (!NAME.test(name)) found.push(`"${name}" is not a valid analyzer name.`);
  }
  return found;
}

/** Mirror of the server computation, applied to the answers typed in the preview. */
function simulate(cfg: XenoScoreSettings, answers: Record<string, Answer>) {
  const points: Partial<Record<Verdict, number>> = {
    clean: cfg.points_clean,
    suspicious: cfg.points_suspicious,
    malicious: cfg.points_malicious,
  };
  let weighted = 0;
  let total = 0;
  let sources = 0;
  for (const [name, answer] of Object.entries(answers)) {
    if (!answer || points[answer] === undefined) continue;
    const weight = cfg.weights[name] ?? cfg.default_weight;
    if (weight <= 0) continue;
    weighted += weight * (points[answer] as number);
    total += weight;
    sources += 1;
  }
  if (total === 0) return { score: null, band: 'unknown' as Verdict, sources };
  const score = clamp(Math.round(weighted / total), 0, 100);
  let band: Verdict = 'clean';
  if (sources < cfg.min_sources) band = 'unknown';
  else if (score >= cfg.malicious_from) band = 'malicious';
  else if (score >= cfg.suspicious_from) band = 'suspicious';
  return { score, band, sources };
}

function NumberField({
  id,
  label,
  hint,
  value,
  min,
  max,
  step = 1,
  onChange,
}: {
  id: string;
  label: string;
  hint?: string;
  value: number;
  min: number;
  max: number;
  step?: number;
  onChange: (value: number) => void;
}) {
  return (
    <div>
      <label htmlFor={id} className="field-label">
        {label}
      </label>
      <Input
        id={id}
        type="number"
        inputMode="decimal"
        min={min}
        max={max}
        step={step}
        value={value}
        onChange={(event) => onChange(clamp(Number(event.target.value), min, max))}
        className="tabular"
      />
      {hint ? <p className="mt-1.5 text-xs text-faint">{hint}</p> : null}
    </div>
  );
}

function BandBar({ cfg }: { cfg: XenoScoreSettings }) {
  const suspicious = clamp(cfg.suspicious_from, 0, 100);
  const malicious = clamp(Math.max(cfg.malicious_from, suspicious), 0, 100);
  const segments: { band: Verdict; from: number; to: number }[] = [
    { band: 'clean', from: 0, to: suspicious },
    { band: 'suspicious', from: suspicious, to: malicious },
    { band: 'malicious', from: malicious, to: 100 },
  ];
  return (
    <div>
      <div
        className="flex h-3 w-full overflow-hidden rounded-pill border border-border"
        role="img"
        aria-label={`Clean below ${suspicious}, Suspicious from ${suspicious}, Malicious from ${malicious}`}
      >
        {segments.map((segment) => (
          <span
            key={segment.band}
            className={VERDICT_FILL[segment.band]}
            style={{ width: `${segment.to - segment.from}%` }}
          />
        ))}
      </div>
      <div className="relative mt-1 h-4 text-xs tabular text-faint">
        <span className="absolute left-0">0</span>
        <span className="absolute -translate-x-1/2" style={{ left: `${suspicious}%` }}>
          {suspicious}
        </span>
        <span className="absolute -translate-x-1/2" style={{ left: `${malicious}%` }}>
          {malicious}
        </span>
        <span className="absolute right-0">100</span>
      </div>
    </div>
  );
}

export function XenoScorePage() {
  const queryClient = useQueryClient();
  const toast = useToast();

  const settings = useQuery({ queryKey: SETTINGS_KEY, queryFn: settingsApi.read });
  const analyzers = useQuery({
    queryKey: ['admin', 'plugins', 'analyzer'],
    queryFn: () => adminApi.plugins('analyzer'),
    staleTime: 60_000,
  });

  const stored = useMemo(() => normalise(settings.data?.sections?.[SECTION]), [settings.data]);
  const [draft, setDraft] = useState<XenoScoreSettings | null>(null);
  const [filter, setFilter] = useState('');
  const [added, setAdded] = useState('');
  const [answers, setAnswers] = useState<Record<string, Answer>>({});

  // Start from what is stored, and again after each save or reload.
  useEffect(() => {
    if (settings.data) setDraft(normalise(settings.data.sections?.[SECTION]));
  }, [settings.data]);

  const save = useMutation({
    mutationFn: (values: XenoScoreSettings) =>
      settingsApi.saveSection(SECTION, values as unknown as Record<string, unknown>),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: SETTINGS_KEY });
      toast.success('Xeno-Score settings saved', 'New results use them at once.');
    },
    onError: (error) =>
      toast.error(
        'The Xeno-Score settings could not be saved',
        error instanceof ApiError ? error.message : 'Unexpected failure.',
      ),
  });

  const cfg = draft ?? stored;
  const dirty = draft !== null && JSON.stringify(draft) !== JSON.stringify(stored);
  const issues = useMemo(() => problems(cfg), [cfg]);

  const rows = useMemo(() => {
    const known = new Map<string, string>();
    for (const plugin of analyzers.data ?? []) known.set(plugin.name.toLowerCase(), plugin.label);
    for (const name of Object.keys(cfg.weights)) if (!known.has(name)) known.set(name, name);
    return [...known.entries()]
      .map(([name, label]) => ({ name, label }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [analyzers.data, cfg.weights]);

  const needle = filter.trim().toLowerCase();
  const visible = rows.filter(
    (row) => needle === '' || row.name.includes(needle) || row.label.toLowerCase().includes(needle),
  );

  const preview = useMemo(() => simulate(cfg, answers), [cfg, answers]);

  if (settings.isLoading) {
    return (
      <div className="mx-auto max-w-5xl">
        <PageHeader breadcrumb={['Home', 'Admin', 'Xeno-Score']} title="Xeno-Score" />
        <Skeleton className="h-40" />
      </div>
    );
  }
  if (settings.error || !settings.data) {
    return (
      <div className="mx-auto max-w-5xl">
        <PageHeader breadcrumb={['Home', 'Admin', 'Xeno-Score']} title="Xeno-Score" />
        <ErrorBanner
          message={
            settings.error instanceof ApiError
              ? settings.error.message
              : 'The settings could not be loaded.'
          }
          onRetry={() => void settings.refetch()}
        />
      </div>
    );
  }

  const patch = (change: Partial<XenoScoreSettings>) => setDraft({ ...cfg, ...change });
  const setWeight = (name: string, raw: string) => {
    const weights = { ...cfg.weights };
    if (raw === '') delete weights[name];
    else weights[name] = clamp(Number(raw), 0, 100);
    patch({ weights });
  };
  const addSource = () => {
    const name = added.trim().toLowerCase();
    if (!NAME.test(name)) {
      toast.error('Not a valid analyzer name', 'Use lowercase letters, digits, "_", "-" or ".".');
      return;
    }
    patch({ weights: { ...cfg.weights, [name]: cfg.weights[name] ?? cfg.default_weight } });
    setAdded('');
  };
  const weighted = rows.filter((row) => (cfg.weights[row.name] ?? cfg.default_weight) > 0).length;

  return (
    <div className="mx-auto max-w-5xl pb-24">
      <PageHeader
        breadcrumb={['Home', 'Admin', 'Xeno-Score']}
        title="Xeno-Score"
        description="A weighted 0-100 second opinion shown beside the verdict. The job verdict itself stays the worst one any source reported; this score never changes it."
        actions={
          <Button
            variant="secondary"
            icon={<RotateCcw className="h-4 w-4" aria-hidden />}
            onClick={() => setDraft({ ...DEFAULTS, weights: { ...DEFAULTS.weights } })}
          >
            Reset to defaults
          </Button>
        }
      />

      {!cfg.enabled ? (
        <div className="mb-4 flex items-start gap-2 rounded-lg border border-warning-border bg-warning-soft px-4 py-3 text-sm text-warning">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          <p>The score is switched off: it is not computed or shown anywhere.</p>
        </div>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr]">
        <div className="space-y-6">
          <Card title="Display" description="Where an analyst sees the score.">
            <div className="space-y-4">
              <Toggle
                checked={cfg.enabled}
                onChange={(enabled) => patch({ enabled })}
                label="Compute the Xeno-Score"
                description="Off hides it everywhere."
              />
              <Toggle
                checked={cfg.show_in_results}
                disabled={!cfg.enabled}
                onChange={(show_in_results) => patch({ show_in_results })}
                label="Show it on results"
                description="The job page and the investigation recap."
              />
              <Toggle
                checked={cfg.show_in_exports}
                disabled={!cfg.enabled}
                onChange={(show_in_exports) => patch({ show_in_exports })}
                label="Include it in exports"
                description="The HTML report."
              />
            </div>
          </Card>

          <Card
            title="Bands"
            description="Where the 0-100 score reads as Clean, Suspicious or Malicious."
          >
            <BandBar cfg={cfg} />
            <div className="mt-4 grid gap-4 sm:grid-cols-3">
              <NumberField
                id="suspicious-from"
                label="Suspicious from"
                hint="Below this: Clean."
                value={cfg.suspicious_from}
                min={0}
                max={100}
                onChange={(suspicious_from) => patch({ suspicious_from })}
              />
              <NumberField
                id="malicious-from"
                label="Malicious from"
                hint="At or above: Malicious."
                value={cfg.malicious_from}
                min={0}
                max={100}
                onChange={(malicious_from) => patch({ malicious_from })}
              />
              <NumberField
                id="min-sources"
                label="Minimum sources"
                hint="Fewer sources with a verdict: Unknown."
                value={cfg.min_sources}
                min={1}
                max={50}
                onChange={(min_sources) => patch({ min_sources })}
              />
            </div>
          </Card>

          <Card
            title="Points per verdict"
            description="What an analyzer's verdict is worth before weighting. An Unknown verdict, or a failed analyzer, is left out rather than counted as zero."
          >
            <div className="grid gap-4 sm:grid-cols-3">
              <NumberField
                id="points-clean"
                label="Clean"
                value={cfg.points_clean}
                min={0}
                max={100}
                onChange={(points_clean) => patch({ points_clean })}
              />
              <NumberField
                id="points-suspicious"
                label="Suspicious"
                value={cfg.points_suspicious}
                min={0}
                max={100}
                onChange={(points_suspicious) => patch({ points_suspicious })}
              />
              <NumberField
                id="points-malicious"
                label="Malicious"
                value={cfg.points_malicious}
                min={0}
                max={100}
                onChange={(points_malicious) => patch({ points_malicious })}
              />
            </div>
          </Card>

          <Card
            title="Analyzer weights"
            description="A higher weight pulls the score towards that source. Weights are relative: only the sources that answered are compared. A weight of 0 leaves the source out."
            actions={<Badge>{weighted} counted</Badge>}
          >
            <div className="mb-4 max-w-xs">
              <NumberField
                id="default-weight"
                label="Default weight"
                hint="For any analyzer without its own weight."
                value={cfg.default_weight}
                min={0}
                max={100}
                step={0.5}
                onChange={(default_weight) => patch({ default_weight })}
              />
            </div>

            <div className="relative mb-3">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-faint"
                aria-hidden
              />
              <Input
                value={filter}
                onChange={(event) => setFilter(event.target.value)}
                placeholder="Filter analyzers"
                aria-label="Filter analyzers"
                className="pl-9"
              />
            </div>

            {analyzers.error ? (
              <p className="mb-3 text-xs text-muted">
                The analyzer list could not be loaded; only the weights already set are shown. Add a
                source by name below.
              </p>
            ) : null}

            {visible.length === 0 ? (
              <p className="rounded-lg border border-border px-4 py-6 text-center text-sm text-muted">
                {analyzers.isLoading ? 'Loading analyzers…' : 'No analyzer matches this filter.'}
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs text-faint">
                      <th className="py-1.5 pr-3 font-medium">Analyzer</th>
                      <th className="w-28 py-1.5 pr-3 font-medium">Weight</th>
                      <th className="w-36 py-1.5 pr-3 font-medium">Try in preview</th>
                      <th className="w-8" />
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((row) => {
                      const own = cfg.weights[row.name];
                      const effective = own ?? cfg.default_weight;
                      return (
                        <tr key={row.name} className="border-t border-border-subtle">
                          <td className="py-2 pr-3">
                            <span className="font-medium">{row.label}</span>
                            <span className="ml-2 font-mono text-xs text-muted">{row.name}</span>
                            {effective <= 0 ? (
                              <Badge tone="warning" className="ml-2">
                                Excluded
                              </Badge>
                            ) : null}
                          </td>
                          <td className="py-2 pr-3">
                            <Input
                              type="number"
                              min={0}
                              max={100}
                              step={0.5}
                              value={own ?? ''}
                              placeholder={String(cfg.default_weight)}
                              aria-label={`Weight of ${row.name}`}
                              onChange={(event) => setWeight(row.name, event.target.value)}
                              className="h-8 tabular"
                            />
                          </td>
                          <td className="py-2 pr-3">
                            <Select
                              aria-label={`Sample verdict for ${row.name}`}
                              value={answers[row.name] ?? ''}
                              onChange={(event) =>
                                setAnswers({
                                  ...answers,
                                  [row.name]: event.target.value as Answer,
                                })
                              }
                              className="h-8"
                            >
                              <option value="">No answer</option>
                              <option value="clean">Clean</option>
                              <option value="suspicious">Suspicious</option>
                              <option value="malicious">Malicious</option>
                              <option value="unknown">Unknown</option>
                            </Select>
                          </td>
                          <td className="py-2 text-right">
                            {own !== undefined ? (
                              <Button
                                variant="ghost"
                                size="sm"
                                aria-label={`Use the default weight for ${row.name}`}
                                title="Use the default weight"
                                icon={<X className="h-3.5 w-3.5" aria-hidden />}
                                onClick={() => setWeight(row.name, '')}
                              />
                            ) : null}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            <div className="mt-4 flex gap-2">
              <Input
                value={added}
                onChange={(event) => setAdded(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') addSource();
                }}
                placeholder="Add an analyzer by name, e.g. my_custom_analyzer"
                aria-label="Add an analyzer by name"
                className="font-mono"
              />
              <Button
                variant="secondary"
                icon={<Plus className="h-4 w-4" aria-hidden />}
                onClick={addSource}
                disabled={added.trim() === ''}
              >
                Add
              </Button>
            </div>
          </Card>
        </div>

        <aside className="lg:sticky lg:top-4 lg:self-start">
          <Card
            title="Preview"
            description="Your draft applied to the sample verdicts picked in the weights table."
          >
            <p className="text-xs font-medium uppercase tracking-wide text-faint">Xeno-Score</p>
            <p className="mt-1 text-4xl font-semibold tabular">
              {preview.score === null ? '—' : preview.score}
              <span className="ml-1 text-base font-normal text-muted">/ 100</span>
            </p>
            <p className={`mt-1 text-sm font-medium ${BAND_TEXT[preview.band]}`}>
              {BAND_LABEL[preview.band]}
            </p>
            <p className="mt-2 text-xs text-muted">
              {preview.sources === 0
                ? 'Pick a sample verdict for a few analyzers to see the result.'
                : `Computed over ${preview.sources} source${preview.sources === 1 ? '' : 's'}.`}
            </p>
            {Object.values(answers).some(Boolean) ? (
              <Button
                className="mt-3"
                variant="ghost"
                size="sm"
                icon={<Undo2 className="h-3.5 w-3.5" aria-hidden />}
                onClick={() => setAnswers({})}
              >
                Clear the sample
              </Button>
            ) : null}
          </Card>
        </aside>
      </div>

      <div className="fixed inset-x-0 bottom-0 z-20 border-t border-border bg-surface/95 px-4 py-3 backdrop-blur">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 text-sm">
            {issues.length > 0 ? (
              <p className="text-danger" role="alert">
                {issues[0]}
              </p>
            ) : dirty ? (
              <p className="text-muted">You have unsaved changes.</p>
            ) : (
              <p className="text-faint">All changes are saved.</p>
            )}
          </div>
          <div className="flex gap-2">
            <Button
              variant="secondary"
              disabled={!dirty || save.isPending}
              onClick={() => setDraft(stored)}
            >
              Discard
            </Button>
            <Button
              icon={<Save className="h-4 w-4" aria-hidden />}
              disabled={!dirty || issues.length > 0 || save.isPending}
              onClick={() => save.mutate(cfg)}
            >
              {save.isPending ? 'Saving…' : 'Save'}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
