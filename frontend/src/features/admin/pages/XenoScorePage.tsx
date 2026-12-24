/** Admin page for the Xeno-Score: how much each analyzer is trusted, what a verdict is
 * worth, how fast evidence ages, where the bands start, and the lists that override it.
 *
 * The score is a second opinion shown beside the job verdict. It never changes the verdict.
 * Nothing here is saved until Save is pressed; a preview applies the draft to a few sample
 * answers (with the same Noisy-OR, decay and veto rules as the server) so a change can be
 * judged before it reaches an analyst.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Plus, RotateCcw, Save, Search, Undo2, X } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, ErrorBanner, Input, Select, Skeleton, Toggle } from '@/components/ui';
import { VERDICT_FILL } from '@/components/ui/verdict';
import { useToast } from '@/components/ui/Toast';
import { useUnsavedChanges } from '@/lib/useUnsavedChanges';
import { ApiError } from '@/lib/api-client';
import { fill, rich, strings } from '@/lib/i18n';
import type {
  Verdict,
  XenoReferenceList,
  XenoScoreListEntry,
  XenoScoreSettings,
} from '@/lib/types';
import { adminApi } from '../api';
import { settingsApi } from '../settings/api';

const SETTINGS_KEY = ['admin', 'settings'];
const SECTION = 'xeno_score';

const IOC_TYPES = ['ip', 'domain', 'url', 'hash', 'file', 'phone', 'crypto', 'generic'] as const;

const DEFAULT_HALF_LIFE: Record<string, number | null> = {
  ip: 30,
  domain: 180,
  url: 60,
  hash: null,
  file: null,
  phone: 365,
  crypto: 365,
  generic: 180,
};

const DEFAULTS: XenoScoreSettings = {
  enabled: true,
  show_in_results: true,
  show_in_exports: true,
  reliability: { virustotal: 90, abuseipdb: 70 },
  reliability_by_type: {},
  default_reliability: 40,
  strength_suspicious: 50,
  strength_malicious: 100,
  half_life_days: { ...DEFAULT_HALF_LIFE },
  min_sources: 1,
  suspicious_from: 25,
  malicious_from: 60,
  apply_refexposer_veto: true,
  tranco_veto: false,
  nsrl_veto: false,
  allowlist: [],
  hardlist: [],
};

const BAND_LABEL: Record<Verdict, string> = {
  unknown: strings.common.unknown,
  clean: strings.common.clean,
  suspicious: strings.common.suspicious,
  malicious: strings.common.malicious,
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
    reliability: { ...(raw.reliability ?? DEFAULTS.reliability) },
    reliability_by_type: Object.fromEntries(
      Object.entries(raw.reliability_by_type ?? {}).map(([kind, map]) => [kind, { ...map }]),
    ),
    half_life_days: { ...DEFAULT_HALF_LIFE, ...(raw.half_life_days ?? {}) },
    allowlist: [...(raw.allowlist ?? [])],
    hardlist: [...(raw.hardlist ?? [])],
  };
}

function clamp(value: number, min: number, max: number): number {
  if (Number.isNaN(value)) return min;
  return Math.min(max, Math.max(min, value));
}

/** The same rules as the API, so a mistake is shown before the request is sent. */
function problems(cfg: XenoScoreSettings): string[] {
  const found: string[] = [];
  if (cfg.strength_suspicious > cfg.strength_malicious) {
    found.push(strings.xenoScorePage.aSuspiciousVerdictCannotBeStronger);
  }
  if (cfg.suspicious_from > cfg.malicious_from) {
    found.push(strings.xenoScorePage.theSuspiciousBandMustStartAtOrBelow);
  }
  for (const name of Object.keys(cfg.reliability)) {
    if (!NAME.test(name))
      found.push(fill(strings.xenoScorePage.nameIsNotAValidAnalyzerName, { name }));
  }
  for (const [kind, days] of Object.entries(cfg.half_life_days)) {
    if (days !== null && !(days > 0 && days <= 36500)) {
      found.push(fill(strings.xenoScorePage.theHalfLifeOfKindMustBeBetween0And, { kind }));
    }
  }
  for (const [label, list] of [
    ['allowlist', cfg.allowlist],
    ['hard-block list', cfg.hardlist],
  ] as const) {
    for (const entry of list) {
      if (!entry.value.trim() || /\s/.test(entry.value.trim())) {
        found.push(fill(strings.xenoScorePage.anEntryOfTheLabelMustBeOneObservable, { label }));
        break;
      }
    }
  }
  return found;
}

function reliabilityOf(cfg: XenoScoreSettings, kind: string, name: string): number {
  return cfg.reliability_by_type[kind]?.[name] ?? cfg.reliability[name] ?? cfg.default_reliability;
}

interface Sample {
  kind: string;
  ageDays: number;
  answers: Record<string, Answer>;
  observable: string;
}

function listHit(list: XenoScoreListEntry[], observable: string): XenoScoreListEntry | undefined {
  const name = observable.trim().toLowerCase().replace(/\.$/, '');
  if (!name) return undefined;
  return list.find((entry) => {
    const value = entry.value.trim().toLowerCase();
    return name === value || (entry.match === 'subdomains' && name.endsWith(`.${value}`));
  });
}

/** Mirror of the server computation, applied to the answers typed in the preview. */
function simulate(cfg: XenoScoreSettings, sample: Sample, reference: string | null = null) {
  const strength: Partial<Record<Verdict, number>> = {
    clean: 0,
    suspicious: cfg.strength_suspicious / 100,
    malicious: cfg.strength_malicious / 100,
  };
  const half = cfg.half_life_days[sample.kind] ?? null;
  const decay = half === null ? 1 : 0.5 ** (sample.ageDays / half);
  let survival = 1;
  let sources = 0;
  let expected = 0;
  let answered = 0;
  for (const [name, answer] of Object.entries(sample.answers)) {
    if (!answer) continue;
    const initial = reliabilityOf(cfg, sample.kind, name) / 100;
    if (initial <= 0) continue;
    expected += initial;
    answered += initial;
    const p = strength[answer];
    if (p === undefined) continue;
    survival *= 1 - Math.min(p * initial * decay, 0.999999);
    sources += 1;
  }
  const raw = sources === 0 ? null : clamp(Math.round((1 - survival) * 100), 0, 100);
  const hard = listHit(cfg.hardlist, sample.observable);
  const allowed = listHit(cfg.allowlist, sample.observable);
  // Same order as the server: hard-block, then allowlist, then an imported reference list.
  const veto = hard ? 'hard-block list' : allowed ? 'allowlist' : reference;
  const score = hard ? 100 : allowed || reference ? 0 : raw;
  let band: Verdict = 'unknown';
  if (score !== null && (veto || sources >= cfg.min_sources)) {
    band = 'clean';
    if (score >= cfg.malicious_from) band = 'malicious';
    else if (score >= cfg.suspicious_from) band = 'suspicious';
  }
  const confidence = expected > 0 ? Math.round((100 * answered) / expected) : 0;
  return { score, band, sources, veto, confidence, decay };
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
        aria-label={fill(strings.xenoScorePage.cleanBelowSuspiciousSuspiciousFrom, {
          suspicious,
          malicious,
        })}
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

function ListEditor({
  title,
  description,
  entries,
  defaultLabel,
  onChange,
}: {
  title: string;
  description: string;
  entries: XenoScoreListEntry[];
  defaultLabel: string;
  onChange: (entries: XenoScoreListEntry[]) => void;
}) {
  const [value, setValue] = useState('');
  const [bulk, setBulk] = useState('');
  const add = () => {
    const cleaned = value.trim().toLowerCase();
    if (!cleaned || /\s/.test(cleaned)) return;
    if (entries.some((entry) => entry.value === cleaned)) {
      setValue('');
      return;
    }
    onChange([...entries, { value: cleaned, match: 'exact', label: defaultLabel, note: '' }]);
    setValue('');
  };
  const addBulk = () => {
    const known = new Set(entries.map((entry) => entry.value));
    const fresh: XenoScoreListEntry[] = [];
    for (const line of bulk.split(/\r?\n/)) {
      const cleaned = line.trim().toLowerCase();
      if (!cleaned || /\s/.test(cleaned) || known.has(cleaned)) continue;
      known.add(cleaned);
      fresh.push({ value: cleaned, match: 'exact', label: defaultLabel, note: '' });
    }
    onChange([...entries, ...fresh]);
    setBulk('');
  };
  const update = (index: number, change: Partial<XenoScoreListEntry>) =>
    onChange(entries.map((entry, i) => (i === index ? { ...entry, ...change } : entry)));

  return (
    <Card title={title} description={description} actions={<Badge>{entries.length}</Badge>}>
      {entries.length > 0 ? (
        <div className="mb-4 max-h-80 overflow-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-faint">
                <th className="py-1.5 pr-3 font-medium">{strings.common.observable}</th>
                <th className="w-32 py-1.5 pr-3 font-medium">{strings.xenoScorePage.match}</th>
                <th className="w-28 py-1.5 pr-3 font-medium">{strings.common.source}</th>
                <th className="w-8" />
              </tr>
            </thead>
            <tbody>
              {entries.map((entry, index) => (
                <tr key={`${entry.value}-${index}`} className="border-t border-border-subtle">
                  <td className="py-2 pr-3 font-mono text-xs">{entry.value}</td>
                  <td className="py-2 pr-3">
                    <Select
                      aria-label={fill(strings.xenoScorePage.matchModeOfValue, {
                        value: entry.value,
                      })}
                      value={entry.match}
                      onChange={(event) =>
                        update(index, { match: event.target.value as 'exact' | 'subdomains' })
                      }
                      className="h-8"
                    >
                      <option value="exact">{strings.xenoScorePage.exact}</option>
                      <option value="subdomains">{strings.xenoScorePage.subdomains}</option>
                    </Select>
                  </td>
                  <td className="py-2 pr-3">
                    <Input
                      aria-label={fill(strings.xenoScorePage.sourceOfValue, { value: entry.value })}
                      value={entry.label}
                      maxLength={40}
                      onChange={(event) => update(index, { label: event.target.value })}
                      className="h-8"
                    />
                  </td>
                  <td className="py-2 text-right">
                    <Button
                      variant="ghost"
                      size="sm"
                      aria-label={fill(strings.xenoScorePage.removeValue, { value: entry.value })}
                      icon={<X className="h-3.5 w-3.5" aria-hidden />}
                      onClick={() => onChange(entries.filter((_, i) => i !== index))}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="mb-4 rounded-lg border border-border px-4 py-5 text-center text-sm text-muted">
          {strings.xenoScorePage.nothingListed}
        </p>
      )}
      <div className="flex gap-2">
        <Input
          value={value}
          onChange={(event) => setValue(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Enter') add();
          }}
          placeholder={strings.xenoScorePage.exampleCom198511007OrAHash}
          aria-label={fill(strings.xenoScorePage.addToTheTitle, { title: title.toLowerCase() })}
          className="font-mono"
        />
        <Button
          variant="secondary"
          icon={<Plus className="h-4 w-4" aria-hidden />}
          onClick={add}
          disabled={value.trim() === ''}
        >
          {strings.common.add}
        </Button>
      </div>
      <details className="mt-3">
        <summary className="cursor-pointer text-xs text-muted">
          {strings.xenoScorePage.pasteAListOnePerLine}
        </summary>
        <textarea
          value={bulk}
          onChange={(event) => setBulk(event.target.value)}
          rows={4}
          aria-label={fill(strings.xenoScorePage.bulkAddToTheTitle, { title: title.toLowerCase() })}
          className="mt-2 w-full rounded-lg border border-border bg-surface p-2 font-mono text-xs"
        />
        <Button
          className="mt-2"
          variant="secondary"
          size="sm"
          onClick={addBulk}
          disabled={bulk.trim() === ''}
        >
          {strings.xenoScorePage.addTheLines}
        </Button>
      </details>
    </Card>
  );
}

const LISTS_KEY = ['admin', 'xeno-score', 'lists'];
const MATCH_KEY = ['admin', 'xeno-score', 'list-match'];

/** Which imported list the preview checks, by observable type, when its switch is on. */
function referenceListFor(cfg: XenoScoreSettings, kind: string): XenoReferenceList['id'] | null {
  if (cfg.tranco_veto && (kind === 'domain' || kind === 'url')) return 'tranco';
  if (cfg.nsrl_veto && (kind === 'hash' || kind === 'file')) return 'nsrl';
  return null;
}

/** A value that follows `value` once it has stopped changing for `delay` ms. */
function useDebounced<T>(value: T, delay: number): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(value), delay);
    return () => window.clearTimeout(timer);
  }, [value, delay]);
  return settled;
}

/** Import the Tranco and NSRL files placed on the server. Nothing is downloaded. */
function ReferenceListsCard() {
  const queryClient = useQueryClient();
  const toast = useToast();
  // An import runs in the background on the server: poll while one is running.
  const lists = useQuery({
    queryKey: LISTS_KEY,
    queryFn: adminApi.xenoScoreLists,
    refetchInterval: (query) =>
      query.state.data?.lists.some((list) => list.importing) ? 2000 : false,
  });
  const [files, setFiles] = useState<Record<string, string>>({});
  const [topN, setTopN] = useState<Record<string, string>>({});
  const running = useRef<Set<string>>(new Set());

  // Tell the administrator when a background import they followed here ends.
  useEffect(() => {
    for (const list of lists.data?.lists ?? []) {
      if (list.importing) {
        running.current.add(list.id);
      } else if (running.current.delete(list.id)) {
        if (list.last_error)
          toast.error(
            fill(strings.xenoScorePage.labelImportFailed, { label: list.label }),
            list.last_error,
          );
        else
          toast.success(
            strings.xenoScorePage.referenceListImported,
            fill(strings.xenoScorePage.entriesEntriesInLabel, {
              entries: list.entries.toLocaleString(),
              label: list.label,
            }),
          );
        // The preview's matches may have changed with the new list.
        void queryClient.invalidateQueries({ queryKey: MATCH_KEY });
      }
    }
  }, [lists.data, toast, queryClient]);

  const refresh = (data: { lists: XenoReferenceList[]; import_files: string[] }) =>
    queryClient.setQueryData(LISTS_KEY, data);

  const importList = useMutation({
    mutationFn: ({ id, file, top }: { id: XenoReferenceList['id']; file: string; top?: number }) =>
      adminApi.importXenoScoreList(id, { file, top_n: top }),
    onSuccess: (data, vars) => {
      refresh(data);
      toast.success(
        strings.xenoScorePage.importStarted,
        fill(strings.xenoScorePage.readingFileThisPageUpdatesWhenItIs, { file: vars.file }),
      );
    },
    onError: (error) =>
      toast.error(
        strings.xenoScorePage.theImportFailed,
        error instanceof ApiError ? error.message : strings.xenoScorePage.checkTheFileAndTryAgain,
      ),
  });

  const clear = useMutation({
    mutationFn: (id: XenoReferenceList['id']) => adminApi.clearXenoScoreList(id),
    onSuccess: (data) => {
      refresh(data);
      void queryClient.invalidateQueries({ queryKey: MATCH_KEY });
      toast.success(
        strings.xenoScorePage.referenceListCleared,
        strings.xenoScorePage.itsVetoNoLongerApplies,
      );
    },
    onError: (error) =>
      toast.error(
        strings.xenoScorePage.theListCouldNotBeCleared,
        error instanceof ApiError ? error.message : undefined,
      ),
  });

  return (
    <Card
      title={strings.xenoScorePage.referenceLists}
      description={strings.xenoScorePage.trustedListsReadFromFilesOnTheServer}
    >
      {lists.isLoading && <Skeleton className="h-24" />}
      {lists.error && (
        <ErrorBanner
          message={
            lists.error instanceof ApiError
              ? lists.error.message
              : strings.xenoScorePage.theListsCouldNotBeRead
          }
          onRetry={() => void lists.refetch()}
        />
      )}
      {lists.data && (
        <div className="space-y-4">
          {lists.data.import_files.length === 0 && (
            <p className="text-sm text-muted">
              {strings.xenoScorePage.noFileWaitingInTheImportFolderYet}
            </p>
          )}
          {lists.data.lists.map((list) => {
            const file = files[list.id] ?? lists.data.import_files[0] ?? '';
            return (
              <div key={list.id} className="rounded-md border border-border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{list.label}</span>
                  <Badge>
                    {list.loaded
                      ? fill(strings.xenoScorePage.entriesEntries, {
                          entries: list.entries.toLocaleString(),
                        })
                      : strings.xenoScorePage.notImported}
                  </Badge>
                  {list.importing && <Badge>{strings.xenoScorePage.importing}</Badge>}
                </div>
                <p className="mt-1 text-xs text-muted">{list.note}</p>
                {list.last_error && !list.importing && (
                  <p className="mt-1 text-xs text-danger" role="alert">
                    {list.last_error}
                  </p>
                )}
                {list.loaded && (
                  <p className="mt-1 text-xs text-muted">
                    {strings.common.from} {list.source}
                    {fill(strings.xenoScorePage.importedValueTopn, {
                      value: new Date(list.imported_at ?? '').toLocaleString(),
                      topn:
                        list.top_n !== null
                          ? fill(strings.xenoScorePage.topTopnRanks, {
                              topn: list.top_n.toLocaleString(),
                            })
                          : '',
                    })}
                  </p>
                )}
                <div className="mt-3 flex flex-wrap items-end gap-2">
                  <Select
                    aria-label={fill(strings.xenoScorePage.fileForLabel, { label: list.label })}
                    value={file}
                    onChange={(event) => setFiles({ ...files, [list.id]: event.target.value })}
                    disabled={lists.data.import_files.length === 0}
                  >
                    {lists.data.import_files.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </Select>
                  {list.id === 'tranco' && (
                    <Input
                      aria-label={strings.xenoScorePage.keepTheTopRanks}
                      type="number"
                      min={1}
                      max={1000000}
                      className="w-32"
                      value={topN.tranco ?? '10000'}
                      onChange={(event) => setTopN({ ...topN, tranco: event.target.value })}
                    />
                  )}
                  <Button
                    variant="secondary"
                    disabled={!file || importList.isPending || list.importing}
                    onClick={() =>
                      importList.mutate({
                        id: list.id,
                        file,
                        top: list.id === 'tranco' ? Number(topN.tranco ?? '10000') : undefined,
                      })
                    }
                  >
                    {list.loaded ? strings.xenoScorePage.reImport : strings.common.import}
                  </Button>
                  {list.loaded && (
                    <Button
                      variant="ghost"
                      disabled={clear.isPending || list.importing}
                      onClick={() => clear.mutate(list.id)}
                    >
                      {strings.common.clear}
                    </Button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </Card>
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
  const [editType, setEditType] = useState<string>('all');
  const [sample, setSample] = useState<Sample>({
    kind: 'ip',
    ageDays: 0,
    answers: {},
    observable: '',
  });

  // Start from what is stored, and again after each save or reload.
  useEffect(() => {
    if (settings.data) setDraft(normalise(settings.data.sections?.[SECTION]));
  }, [settings.data]);

  const save = useMutation({
    mutationFn: (values: XenoScoreSettings) =>
      settingsApi.saveSection(SECTION, values as unknown as Record<string, unknown>),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: SETTINGS_KEY });
      toast.success(
        strings.xenoScorePage.xenoScoreSettingsSaved,
        strings.xenoScorePage.newResultsUseThemAtOnce,
      );
    },
    onError: (error) =>
      toast.error(
        strings.xenoScorePage.theXenoScoreSettingsCouldNotBeSaved,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      ),
  });

  const cfg = draft ?? stored;
  const dirty = draft !== null && JSON.stringify(draft) !== JSON.stringify(stored);
  useUnsavedChanges(dirty);
  const issues = useMemo(() => problems(cfg), [cfg]);

  const rows = useMemo(() => {
    const known = new Map<string, string>();
    for (const plugin of analyzers.data ?? []) known.set(plugin.name.toLowerCase(), plugin.label);
    for (const name of Object.keys(cfg.reliability)) if (!known.has(name)) known.set(name, name);
    for (const map of Object.values(cfg.reliability_by_type)) {
      for (const name of Object.keys(map)) if (!known.has(name)) known.set(name, name);
    }
    return [...known.entries()]
      .map(([name, label]) => ({ name, label }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [analyzers.data, cfg.reliability, cfg.reliability_by_type]);

  const needle = filter.trim().toLowerCase();
  const visible = rows.filter(
    (row) => needle === '' || row.name.includes(needle) || row.label.toLowerCase().includes(needle),
  );

  // The imported lists live on the server: ask it whether the typed observable is on one.
  const referenceId = referenceListFor(cfg, sample.kind);
  const typed = useDebounced(sample.observable.trim(), 400);
  const referenceMatch = useQuery({
    queryKey: [...MATCH_KEY, referenceId, sample.kind, typed],
    queryFn: () => adminApi.xenoScoreListMatch(referenceId!, typed, sample.kind),
    enabled: referenceId !== null && typed !== '',
    staleTime: 60_000,
  });
  const reference =
    referenceId !== null && typed !== '' && referenceMatch.data?.matched
      ? fill(
          referenceId === 'tranco'
            ? strings.xenoScorePage.referenceListTrancoMatched
            : strings.xenoScorePage.referenceListNsrlMatched,
          { matched: referenceMatch.data.matched },
        )
      : null;

  const preview = useMemo(() => simulate(cfg, sample, reference), [cfg, sample, reference]);

  if (settings.isLoading) {
    return (
      <div className="mx-auto max-w-5xl">
        <PageHeader
          breadcrumb={[strings.common.home, strings.common.admin, strings.common.xenoScore]}
          title={strings.common.xenoScore}
        />
        <Skeleton className="h-40" />
      </div>
    );
  }
  if (settings.error || !settings.data) {
    return (
      <div className="mx-auto max-w-5xl">
        <PageHeader
          breadcrumb={[strings.common.home, strings.common.admin, strings.common.xenoScore]}
          title={strings.common.xenoScore}
        />
        <ErrorBanner
          message={
            settings.error instanceof ApiError
              ? settings.error.message
              : strings.xenoScorePage.theSettingsCouldNotBeLoaded
          }
          onRetry={() => void settings.refetch()}
        />
      </div>
    );
  }

  const patch = (change: Partial<XenoScoreSettings>) => setDraft({ ...cfg, ...change });
  const editing = editType !== 'all';
  const ownValue = (name: string): number | undefined =>
    editing ? cfg.reliability_by_type[editType]?.[name] : cfg.reliability[name];
  const fallbackValue = (name: string): number =>
    editing ? (cfg.reliability[name] ?? cfg.default_reliability) : cfg.default_reliability;
  const setReliability = (name: string, raw: string) => {
    if (editing) {
      const map = { ...(cfg.reliability_by_type[editType] ?? {}) };
      if (raw === '') delete map[name];
      else map[name] = clamp(Number(raw), 0, 100);
      const next = { ...cfg.reliability_by_type, [editType]: map };
      if (Object.keys(map).length === 0) delete next[editType];
      patch({ reliability_by_type: next });
      return;
    }
    const map = { ...cfg.reliability };
    if (raw === '') delete map[name];
    else map[name] = clamp(Number(raw), 0, 100);
    patch({ reliability: map });
  };
  const addSource = () => {
    const name = added.trim().toLowerCase();
    if (!NAME.test(name)) {
      toast.error(
        strings.xenoScorePage.notAValidAnalyzerName,
        strings.xenoScorePage.useLowercaseLettersDigitsOr,
      );
      return;
    }
    if (editing) {
      setReliability(name, String(fallbackValue(name)));
    } else {
      patch({
        reliability: {
          ...cfg.reliability,
          [name]: cfg.reliability[name] ?? cfg.default_reliability,
        },
      });
    }
    setAdded('');
  };
  const counted = rows.filter((row) => reliabilityOf(cfg, 'generic', row.name) > 0).length;
  const setHalfLife = (kind: string, raw: string) => {
    const next = { ...cfg.half_life_days };
    next[kind] = raw === '' ? null : clamp(Number(raw), 0.5, 36500);
    patch({ half_life_days: next });
  };

  return (
    <div className="mx-auto max-w-5xl pb-24">
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.admin, strings.common.xenoScore]}
        title={strings.common.xenoScore}
        description={strings.xenoScorePage.aMaliciousScore0100NoisyOrOverThe}
        actions={
          <Button
            variant="secondary"
            icon={<RotateCcw className="h-4 w-4" aria-hidden />}
            onClick={() => setDraft(normalise(undefined))}
          >
            {strings.xenoScorePage.resetToDefaults}
          </Button>
        }
      />

      {!cfg.enabled ? (
        <div className="mb-4 flex items-start gap-2 rounded-lg border border-warning-border bg-warning-soft px-4 py-3 text-sm text-warning">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          <p>{strings.xenoScorePage.theScoreIsSwitchedOffItIsNotComputed}</p>
        </div>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr]">
        <div className="space-y-6">
          <Card
            title={strings.xenoScorePage.display}
            description={strings.xenoScorePage.whereAnAnalystSeesTheScore}
          >
            <div className="space-y-4">
              <Toggle
                checked={cfg.enabled}
                onChange={(enabled) => patch({ enabled })}
                label={strings.xenoScorePage.computeTheXenoScore}
                description={strings.xenoScorePage.offHidesItEverywhere}
              />
              <Toggle
                checked={cfg.show_in_results}
                disabled={!cfg.enabled}
                onChange={(show_in_results) => patch({ show_in_results })}
                label={strings.xenoScorePage.showItOnResults}
                description={strings.xenoScorePage.theJobPageAndTheInvestigationRecap}
              />
              <Toggle
                checked={cfg.show_in_exports}
                disabled={!cfg.enabled}
                onChange={(show_in_exports) => patch({ show_in_exports })}
                label={strings.xenoScorePage.includeItInExports}
                description={strings.xenoScorePage.theHtmlReport}
              />
            </div>
          </Card>

          <Card
            title={strings.xenoScorePage.bands}
            description={strings.xenoScorePage.whereThe0100MaliciousScoreReadsAs}
          >
            <BandBar cfg={cfg} />
            <div className="mt-4 grid gap-4 sm:grid-cols-3">
              <NumberField
                id="suspicious-from"
                label={strings.xenoScorePage.suspiciousFrom}
                hint={strings.xenoScorePage.belowThisClean}
                value={cfg.suspicious_from}
                min={0}
                max={100}
                onChange={(suspicious_from) => patch({ suspicious_from })}
              />
              <NumberField
                id="malicious-from"
                label={strings.xenoScorePage.maliciousFrom}
                hint={strings.xenoScorePage.atOrAboveMalicious}
                value={cfg.malicious_from}
                min={0}
                max={100}
                onChange={(malicious_from) => patch({ malicious_from })}
              />
              <NumberField
                id="min-sources"
                label={strings.xenoScorePage.minimumSources}
                hint={strings.xenoScorePage.fewerSourcesWithAVerdictUnknownAVeto}
                value={cfg.min_sources}
                min={1}
                max={50}
                onChange={(min_sources) => patch({ min_sources })}
              />
            </div>
          </Card>

          <Card
            title={strings.xenoScorePage.verdictStrength}
            description={strings.xenoScorePage.theProbabilityPAnAnalyzersVerdict}
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <NumberField
                id="strength-suspicious"
                label={strings.xenoScorePage.suspicious}
                value={cfg.strength_suspicious}
                min={0}
                max={100}
                onChange={(strength_suspicious) => patch({ strength_suspicious })}
              />
              <NumberField
                id="strength-malicious"
                label={strings.xenoScorePage.malicious}
                value={cfg.strength_malicious}
                min={0}
                max={100}
                onChange={(strength_malicious) => patch({ strength_malicious })}
              />
            </div>
          </Card>

          <Card
            title={strings.xenoScorePage.timeDecay}
            description={strings.xenoScorePage.aSourcesWeightHalvesEveryHalfLife}
          >
            <div className="grid gap-4 sm:grid-cols-4">
              {IOC_TYPES.map((kind) => (
                <div key={kind}>
                  <label htmlFor={`half-life-${kind}`} className="field-label">
                    {kind}
                  </label>
                  <Input
                    id={`half-life-${kind}`}
                    type="number"
                    min={0.5}
                    max={36500}
                    step={0.5}
                    value={cfg.half_life_days[kind] ?? ''}
                    placeholder={strings.xenoScorePage.noDecay}
                    onChange={(event) => setHalfLife(kind, event.target.value)}
                    className="tabular"
                  />
                  <p className="mt-1 text-xs text-faint">{strings.xenoScorePage.days}</p>
                </div>
              ))}
            </div>
          </Card>

          <Card
            title={strings.xenoScorePage.analyzerReliability}
            description={strings.xenoScorePage.theInitialWeightWOfEachAnalyzerIn}
            actions={<Badge>{fill(strings.xenoScorePage.countedCounted, { counted })}</Badge>}
          >
            <div className="mb-4 grid gap-4 sm:grid-cols-2">
              <NumberField
                id="default-reliability"
                label={strings.xenoScorePage.defaultReliability}
                hint={strings.xenoScorePage.forAnyAnalyzerWithoutItsOwnValue}
                value={cfg.default_reliability}
                min={0}
                max={100}
                step={0.5}
                onChange={(default_reliability) => patch({ default_reliability })}
              />
              <div>
                <label htmlFor="edit-type" className="field-label">
                  {strings.xenoScorePage.editingTheValuesFor}
                </label>
                <Select
                  id="edit-type"
                  value={editType}
                  onChange={(event) => setEditType(event.target.value)}
                >
                  <option value="all">{strings.xenoScorePage.allObservableTypes}</option>
                  {IOC_TYPES.map((kind) => (
                    <option key={kind} value={kind}>
                      {fill(strings.xenoScorePage.onlyKindOverrides, { kind })}
                    </option>
                  ))}
                </Select>
                <p className="mt-1.5 text-xs text-faint">
                  {strings.xenoScorePage.aPerTypeValueWinsOverTheGeneralOne}
                </p>
              </div>
            </div>

            <div className="relative mb-3">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-faint"
                aria-hidden
              />
              <Input
                value={filter}
                onChange={(event) => setFilter(event.target.value)}
                placeholder={strings.xenoScorePage.filterAnalyzers}
                aria-label={strings.xenoScorePage.filterAnalyzers}
                className="pl-9"
              />
            </div>

            {analyzers.error ? (
              <p className="mb-3 text-xs text-muted">
                {strings.xenoScorePage.theAnalyzerListCouldNotBeLoadedOnly}
              </p>
            ) : null}

            {visible.length === 0 ? (
              <p className="rounded-lg border border-border px-4 py-6 text-center text-sm text-muted">
                {analyzers.isLoading
                  ? strings.xenoScorePage.loadingAnalyzers
                  : strings.xenoScorePage.noAnalyzerMatchesThisFilter}
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[36rem] text-sm">
                  <thead>
                    <tr className="text-left text-xs text-faint">
                      <th className="py-1.5 pr-3 font-medium">{strings.common.analyzer}</th>
                      <th className="w-28 py-1.5 pr-3 font-medium">
                        {editing
                          ? fill(strings.xenoScorePage.reliabilityEdittype, { editType })
                          : strings.xenoScorePage.reliability}
                      </th>
                      <th className="w-36 py-1.5 pr-3 font-medium">
                        {strings.xenoScorePage.tryInPreview}
                      </th>
                      <th className="w-8" />
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((row) => {
                      const own = ownValue(row.name);
                      const effective = editing
                        ? reliabilityOf(cfg, editType, row.name)
                        : (cfg.reliability[row.name] ?? cfg.default_reliability);
                      const overridden = Object.values(cfg.reliability_by_type).some(
                        (map) => map[row.name] !== undefined,
                      );
                      return (
                        <tr key={row.name} className="border-t border-border-subtle">
                          <td className="py-2 pr-3">
                            <span className="font-medium">{row.label}</span>
                            <span className="ml-2 font-mono text-xs text-muted">{row.name}</span>
                            {effective <= 0 ? (
                              <Badge tone="warning" className="ml-2">
                                {strings.xenoScorePage.excluded}
                              </Badge>
                            ) : null}
                            {!editing && overridden ? (
                              <Badge className="ml-2">{strings.xenoScorePage.perTypeValues}</Badge>
                            ) : null}
                          </td>
                          <td className="py-2 pr-3">
                            <Input
                              type="number"
                              min={0}
                              max={100}
                              step={0.5}
                              value={own ?? ''}
                              placeholder={String(fallbackValue(row.name))}
                              aria-label={fill(strings.xenoScorePage.reliabilityOfName, {
                                name: row.name,
                              })}
                              onChange={(event) => setReliability(row.name, event.target.value)}
                              className="h-8 tabular"
                            />
                          </td>
                          <td className="py-2 pr-3">
                            <Select
                              aria-label={fill(strings.xenoScorePage.sampleVerdictForName, {
                                name: row.name,
                              })}
                              value={sample.answers[row.name] ?? ''}
                              onChange={(event) =>
                                setSample({
                                  ...sample,
                                  answers: {
                                    ...sample.answers,
                                    [row.name]: event.target.value as Answer,
                                  },
                                })
                              }
                              className="h-8"
                            >
                              <option value="">{strings.xenoScorePage.noAnswer}</option>
                              <option value="clean">{strings.common.clean}</option>
                              <option value="suspicious">{strings.common.suspicious}</option>
                              <option value="malicious">{strings.common.malicious}</option>
                              <option value="unknown">{strings.common.unknown}</option>
                            </Select>
                          </td>
                          <td className="py-2 text-right">
                            {own !== undefined ? (
                              <Button
                                variant="ghost"
                                size="sm"
                                aria-label={fill(
                                  strings.xenoScorePage.useTheFallbackReliabilityForName,
                                  { name: row.name },
                                )}
                                title={strings.xenoScorePage.useTheFallbackValue}
                                icon={<X className="h-3.5 w-3.5" aria-hidden />}
                                onClick={() => setReliability(row.name, '')}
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
                placeholder={strings.xenoScorePage.addAnAnalyzerByNameEGMyCustom}
                aria-label={strings.xenoScorePage.addAnAnalyzerByName}
                className="font-mono"
              />
              <Button
                variant="secondary"
                icon={<Plus className="h-4 w-4" aria-hidden />}
                onClick={addSource}
                disabled={added.trim() === ''}
              >
                {strings.common.add}
              </Button>
            </div>
          </Card>

          <Card
            title={strings.xenoScorePage.vetoes}
            description={strings.xenoScorePage.rulesThatForceTheScoreRegardlessOf}
          >
            <Toggle
              checked={cfg.apply_refexposer_veto}
              onChange={(apply_refexposer_veto) => patch({ apply_refexposer_veto })}
              label={strings.xenoScorePage.honourRefexposerOverrides}
              description={strings.xenoScorePage.anAnalyzerThatReportsAnObservableAs}
            />
            <Toggle
              checked={cfg.tranco_veto}
              onChange={(tranco_veto) => patch({ tranco_veto })}
              label={strings.xenoScorePage.honourTheImportedTrancoList}
              description={strings.xenoScorePage.aDomainOrUrlWhoseExactHostIsInTheTop}
            />
            <Toggle
              checked={cfg.nsrl_veto}
              onChange={(nsrl_veto) => patch({ nsrl_veto })}
              label={strings.xenoScorePage.honourTheImportedNsrlList}
              description={strings.xenoScorePage.aHashOrFileWhoseSha1OrMd5IsInThe}
            />
          </Card>

          <ReferenceListsCard />

          <ListEditor
            title={strings.xenoScorePage.allowlist}
            description={strings.xenoScorePage.observablesTrustedEnoughToForceThe}
            entries={cfg.allowlist}
            defaultLabel="internal"
            onChange={(allowlist) => patch({ allowlist })}
          />
          <ListEditor
            title={strings.xenoScorePage.hardBlockList}
            description={strings.xenoScorePage.observablesKnownToBeBadForExampleA}
            entries={cfg.hardlist}
            defaultLabel="internal"
            onChange={(hardlist) => patch({ hardlist })}
          />
        </div>

        <aside className="lg:sticky lg:top-4 lg:self-start">
          <Card
            title={strings.xenoScorePage.preview}
            description={strings.xenoScorePage.yourDraftAppliedToTheSampleVerdicts}
          >
            <div className="mb-3 grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="sample-type" className="field-label">
                  {strings.common.type}
                </label>
                <Select
                  id="sample-type"
                  value={sample.kind}
                  onChange={(event) => setSample({ ...sample, kind: event.target.value })}
                >
                  {IOC_TYPES.map((kind) => (
                    <option key={kind} value={kind}>
                      {kind}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <label htmlFor="sample-age" className="field-label">
                  {strings.xenoScorePage.ageDays}
                </label>
                <Input
                  id="sample-age"
                  type="number"
                  min={0}
                  value={sample.ageDays}
                  onChange={(event) =>
                    setSample({ ...sample, ageDays: clamp(Number(event.target.value), 0, 36500) })
                  }
                  className="tabular"
                />
              </div>
            </div>
            <label htmlFor="sample-observable" className="field-label">
              {strings.xenoScorePage.observableToTestTheLists}
            </label>
            <Input
              id="sample-observable"
              value={sample.observable}
              onChange={(event) => setSample({ ...sample, observable: event.target.value })}
              placeholder={strings.xenoScorePage.optional}
              className="mb-4 font-mono"
            />

            <p className="text-xs font-medium uppercase tracking-wide text-faint">
              {strings.xenoScorePage.maliciousScore}
            </p>
            <p className="mt-1 text-4xl font-semibold tabular">
              {preview.score === null ? '—' : preview.score}
              <span className="ml-1 text-base font-normal text-muted">/ 100</span>
            </p>
            <p className={`mt-1 text-sm font-medium ${BAND_TEXT[preview.band]}`}>
              {BAND_LABEL[preview.band]}
            </p>
            <p className="mt-2 text-sm tabular">
              {rich(strings.xenoScorePage.confidenceStrong, {
                strong: <strong>{preview.confidence}%</strong>,
              })}
            </p>
            <p className="mt-2 text-xs text-muted">
              {preview.veto
                ? fill(strings.xenoScorePage.forcedByTheVeto, { veto: preview.veto })
                : preview.sources === 0
                  ? strings.xenoScorePage.pickASampleVerdictForAFewAnalyzersTo
                  : fill(
                      preview.sources === 1
                        ? strings.xenoScorePage.noisyOrOverSourcesSourceDecayDecay
                        : strings.xenoScorePage.noisyOrOverSourcesSourcesDecayDecay,
                      { sources: preview.sources, decay: preview.decay.toFixed(2) },
                    )}
            </p>
            {Object.values(sample.answers).some(Boolean) ? (
              <Button
                className="mt-3"
                variant="ghost"
                size="sm"
                icon={<Undo2 className="h-3.5 w-3.5" aria-hidden />}
                onClick={() => setSample({ ...sample, answers: {} })}
              >
                {strings.xenoScorePage.clearTheSample}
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
              <p className="text-muted">{strings.xenoScorePage.youHaveUnsavedChanges}</p>
            ) : (
              <p className="text-faint">{strings.xenoScorePage.allChangesAreSaved}</p>
            )}
          </div>
          <div className="flex gap-2">
            <Button
              variant="secondary"
              disabled={!dirty || save.isPending}
              onClick={() => setDraft(stored)}
            >
              {strings.xenoScorePage.discard}
            </Button>
            <Button
              icon={<Save className="h-4 w-4" aria-hidden />}
              disabled={!dirty || issues.length > 0 || save.isPending}
              onClick={() => save.mutate(cfg)}
            >
              {save.isPending ? strings.xenoScorePage.saving : strings.common.save}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
