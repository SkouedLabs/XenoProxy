/**
 * New scan page.
 *
 * The observable is classified by the backend while the analyst types, which
 * drives the plugin and playbook filtering: only what can actually run on the
 * detected type is offered.
 *
 * The page is built around the input rather than around a form. Everything
 * below it appears once there is something to analyse, so an analyst with an
 * address on the clipboard sees one field and nothing else.
 *
 * Analyzers are front and centre. Connectors and pivots sit in their own
 * section and are never pre-selected, because one sends the result to a third
 * party and the other creates further jobs — both have to be a deliberate
 * choice, not something an analyst trips over.
 */

import { keepPreviousData, useMutation, useQuery } from '@tanstack/react-query';
import {
  CircleAlert,
  GitBranch,
  Paperclip,
  Play,
  RefreshCw,
  Send,
  History,
  ChevronDown,
  Sparkles,
  Star,
  StarOff,
  Tag,
  Wand,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';

import { useAuth } from '@/app/auth-context';

import {
  Badge,
  Button,
  Card,
  ErrorBanner,
  Field,
  Input,
  SelectTile,
  Skeleton,
  Toggle,
} from '@/components/ui';
import { TLP_LEVELS, TlpBadge } from '@/components/ui/TlpBadge';
import { useToast } from '@/components/ui/Toast';
import { ObservableTypeBadge, VerdictBadge } from '@/components/ui/verdict';
import { LogoMark } from '@/components/ui/Logo';
import { ApiError } from '@/lib/api-client';
import { formatRelative, formatTtl } from '@/lib/format';
import { fill, rich, strings } from '@/lib/i18n';
import type { Plugin, Tlp } from '@/lib/types';
import { scanApi, type SubmitPayload } from '../api';
import { ApiReproduction } from '../ApiReproduction';
import { fieldErrors, parseTags, scanFormSchema } from '../schemas';

const DEBOUNCE_MS = 350;

/** The connector that asks a language model for a second opinion on the finished job. */
const AI_CONNECTOR = 'ai_assessment';

/** The plugins the backend said can run on this observable, of one phase. */
function runnable(plugins: Plugin[] | undefined, names: string[] | undefined): Plugin[] {
  if (!plugins || !names) return [];
  const allowed = new Set(names);
  return plugins.filter((plugin) => allowed.has(plugin.name));
}

// Used when the analyst has expressed no preference: it needs no credential,
// so it works on a deployment where nothing has been configured yet.
const FALLBACK_PLAYBOOK = 'Free sources only';

const EXAMPLES = [
  '8.8.8.8',
  'example.com',
  'https://example.com/login',
  '44d88612fea8a8f36de82e1278abb02f',
];

/** The digest of a file, computed in the browser so it can drive the preview.
 *
 * The backend hashes the bytes again and uses its own result, so this is a
 * convenience rather than a claim: it lets a picked file flow through the same
 * classification, compatibility and playbook machinery as a typed hash.
 */
async function digestOf(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  const hashed = await window.crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(hashed))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

export function NewScanPage() {
  const navigate = useNavigate();
  const toast = useToast();
  const { user, refresh } = useAuth();

  const [raw, setRaw] = useState('');
  const [debounced, setDebounced] = useState('');
  const [selected, setSelected] = useState<string[]>([]);
  const [selectedConnectors, setSelectedConnectors] = useState<string[]>([]);
  const [selectedPivots, setSelectedPivots] = useState<string[]>([]);
  const [playbook, setPlaybook] = useState<string | null>(null);
  // The analyst's level for this scan. Null means the instance default; choosing a
  // playbook sets it to the playbook's level, and the analyst may then change it.
  const [tlp, setTlp] = useState<Tlp | null>(null);
  const [tagInput, setTagInput] = useState('');
  const [forceRescan, setForceRescan] = useState(false);
  const [throughProxy, setThroughProxy] = useState(false);
  const [chosenProxies, setChosenProxies] = useState<string[]>([]);
  const [sample, setSample] = useState<File | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  // Set once the user's default playbook has been applied, so reopening the
  // page does not re-apply it over a selection they have since changed.
  const defaultApplied = useRef(false);

  useEffect(() => {
    const handle = window.setTimeout(() => setDebounced(raw.trim()), DEBOUNCE_MS);
    return () => window.clearTimeout(handle);
  }, [raw]);

  const previewQuery = useQuery({
    queryKey: ['preview', debounced, sample !== null, tlp],
    queryFn: () => scanApi.preview(debounced, sample !== null, tlp),
    enabled: debounced.length > 0,
    retry: false,
    // Changing the level refetches what can run; the page keeps its shape meanwhile.
    placeholderData: keepPreviousData,
  });

  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: () => scanApi.plugins() });
  const playbooksQuery = useQuery({ queryKey: ['playbooks'], queryFn: scanApi.playbooks });
  const recentQuery = useQuery({
    queryKey: ['jobs', 'recent', 5],
    queryFn: () => scanApi.recent(5),
  });

  const preview = previewQuery.data;
  const previewError = previewQuery.error;

  const plugins = pluginsQuery.data;

  const compatible = useMemo(
    () => runnable(plugins, preview?.compatible_analyzers),
    [plugins, preview?.compatible_analyzers],
  );
  const allConnectors = useMemo(
    () => runnable(plugins, preview?.compatible_connectors),
    [plugins, preview?.compatible_connectors],
  );
  // The AI assessment sends the analyzer results to a language model rather
  // than publishing them, so it is offered on its own, not among the platforms.
  const aiConnector = useMemo(
    () => allConnectors.find((plugin) => plugin.name === AI_CONNECTOR),
    [allConnectors],
  );
  const connectors = useMemo(
    () => allConnectors.filter((plugin) => plugin.name !== AI_CONNECTOR),
    [allConnectors],
  );
  const pivots = useMemo(
    () => runnable(plugins, preview?.compatible_pivots),
    [plugins, preview?.compatible_pivots],
  );

  const unavailable = useMemo<Plugin[]>(() => {
    if (!preview || !plugins) return [];
    const allowed = new Set(preview.compatible_analyzers);
    return plugins.filter(
      (plugin) =>
        plugin.plugin_type === 'analyzer' &&
        !allowed.has(plugin.name) &&
        plugin.supported_types.includes(preview.type),
    );
  }, [preview, plugins]);

  const availablePlaybooks = useMemo(() => {
    if (!preview || !playbooksQuery.data) return [];
    const names = new Set(preview.compatible_playbooks);
    return playbooksQuery.data.filter((entry) => names.has(entry.name));
  }, [preview, playbooksQuery.data]);

  /**
   * Choosing a playbook ticks the analyzers it contains.
   *
   * A playbook is a starting point, not a sealed box: the boxes it ticks are
   * ordinary selections afterwards, so an analyst can drop the one source they
   * do not want without abandoning the preset. The backend honours the explicit
   * list over the playbook's for exactly this reason.
   */
  function choosePlaybook(entry: { name: string; analyzers: string[]; tlp?: Tlp } | null) {
    if (entry === null) {
      setPlaybook(null);
      setSelected([]);
      setTlp(null);
      return;
    }
    setPlaybook(entry.name);
    if (entry.tlp !== undefined && entry.tlp !== (tlp ?? preview?.tlp)) {
      // The level changes what can run. The list is pruned once the new preview
      // arrives, so it is kept whole until then.
      setTlp(entry.tlp);
      setSelected(entry.analyzers);
      return;
    }
    const runnable = new Set(compatible.map((plugin) => plugin.name));
    setSelected(entry.analyzers.filter((analyzer) => runnable.has(analyzer)));
  }

  /**
   * The playbook a scan starts from, applied once the catalogue is known.
   *
   * The analyst's own choice wins. Without one, the page falls back to the
   * keyless preset, so a first scan runs something rather than presenting an
   * empty list of ticks to an analyst who has not configured anything yet.
   */
  useEffect(() => {
    if (defaultApplied.current || compatible.length === 0 || availablePlaybooks.length === 0) {
      return;
    }
    const entry =
      availablePlaybooks.find((item) => item.name === user?.default_playbook) ??
      availablePlaybooks.find((item) => item.name === FALLBACK_PLAYBOOK);
    defaultApplied.current = true;
    if (entry) choosePlaybook(entry);
  }, [user?.default_playbook, availablePlaybooks, compatible]);

  // Keep only selections that remain valid when the observable type changes.
  useEffect(() => {
    if (!preview || previewQuery.isPlaceholderData) return;
    const allowedAnalyzers = new Set(preview.compatible_analyzers);
    const allowedConnectors = new Set(preview.compatible_connectors);
    const allowedPivots = new Set(preview.compatible_pivots);
    setSelected((current) => current.filter((name) => allowedAnalyzers.has(name)));
    setSelectedConnectors((current) => current.filter((name) => allowedConnectors.has(name)));
    setSelectedPivots((current) => current.filter((name) => allowedPivots.has(name)));
    setPlaybook((current) =>
      current && preview.compatible_playbooks.includes(current) ? current : null,
    );
  }, [preview, previewQuery.isPlaceholderData]);

  const tags = useMemo(() => parseTags(tagInput), [tagInput]);
  const [errors, setErrors] = useState<Record<string, string>>({});

  const submitMutation = useMutation({
    mutationFn: scanApi.submit,
    onSuccess: (job) => {
      const analyzerCount = job.reports.filter(
        (report) => report.plugin_type === 'analyzer',
      ).length;
      toast.success(
        strings.newScanPage.theJobHasBeenQueued,
        fill(strings.newScanPage.analyzercountAnalyzerSRunning, { analyzerCount }),
      );
      navigate(`/jobs/${job.id}`);
    },
    onError: (error) => {
      const message =
        error instanceof ApiError ? error.message : strings.newScanPage.theJobCouldNotBeSubmitted;
      toast.error(strings.newScanPage.submissionRefused, message);
    },
  });

  const fileMutation = useMutation({
    mutationFn: ({ file, options }: { file: File; options: Omit<SubmitPayload, 'observable'> }) =>
      scanApi.submitFile(file, options),
    onSuccess: (job) => {
      toast.success(
        strings.newScanPage.theSampleHasBeenQueued,
        fill(strings.newScanPage.countSourceSRunning, { count: job.reports.length }),
      );
      navigate(`/jobs/${job.id}`);
    },
    onError: (error) => {
      const message =
        error instanceof ApiError ? error.message : strings.newScanPage.theFileCouldNotBeSubmitted;
      toast.error(strings.newScanPage.submissionRefused, message);
    },
  });

  const preferenceMutation = useMutation({
    mutationFn: (name: string | null) => scanApi.savePreferences(name),
    onSuccess: async (_result, name) => {
      await refresh();
      toast.success(
        name
          ? fill(strings.newScanPage.nameIsNowYourDefault, { name })
          : strings.newScanPage.defaultPlaybookCleared,
      );
    },
    onError: (error) => {
      const message =
        error instanceof ApiError ? error.message : strings.newScanPage.thePreferenceWasRefused;
      toast.error(strings.newScanPage.preferenceNotSaved, message);
    },
  });

  function toggleIn(setter: React.Dispatch<React.SetStateAction<string[]>>, name: string) {
    setter((current) =>
      current.includes(name) ? current.filter((item) => item !== name) : [...current, name],
    );
  }

  const selectedPlaybook = availablePlaybooks.find((entry) => entry.name === playbook);
  const canSubmit =
    Boolean(preview) && !submitMutation.isPending && (selected.length > 0 || playbook !== null);

  function candidateFromForm() {
    if (!preview) return null;
    return {
      observable: preview.value,
      analyzers: selected,
      connectors: selectedConnectors,
      pivots: selectedPivots,
      playbook,
      tags,
      force_rescan: forceRescan,
      tlp: tlp ?? undefined,
      through_proxy: throughProxy,
      proxy_profiles: throughProxy
        ? chosenProxies.filter((name) =>
            preview.proxy_profiles.some(
              (entry) =>
                entry.name === name && (preview.tlp.toUpperCase() !== 'RED' || entry.red_approved),
            ),
          )
        : [],
    };
  }

  function submit(event: React.FormEvent) {
    event.preventDefault();
    const candidate = candidateFromForm();
    if (!candidate) return;
    const result = scanFormSchema.safeParse(candidate);
    if (!result.success) {
      setErrors(fieldErrors(result));
      return;
    }
    setErrors({});
    if (sample) {
      // The digest travels as the file, not as a value: the backend computes
      // it from the bytes and ignores anything the caller claims.
      const { observable, ...rest } = result.data;
      void observable;
      fileMutation.mutate({ file: sample, options: rest });
      return;
    }
    submitMutation.mutate(result.data);
  }

  async function chooseSample(file: File | null) {
    setSample(file);
    if (!file) {
      setRaw('');
      return;
    }
    // Showing the digest is also how the analyst can tell at a glance whether
    // the team has already looked at this sample.
    setRaw(await digestOf(file));
  }

  const willSpawnChildren =
    selectedPivots.length > 0 || (selectedPlaybook?.pivots ?? []).length > 0;

  return (
    <form onSubmit={submit} className="mx-auto max-w-5xl pb-24">
      {/* The input is the page, so it gets the first screen rather than a
          breadcrumb and a title the analyst does not need to read twice. */}
      <section className="mb-7 text-center">
        <LogoMark size={44} className="mx-auto" />
        <h1 className="mt-3.5 text-3xl font-semibold">
          {rich(strings.newScanPage.whatAreWeSpan, {
            span: <span className="text-gradient">{strings.newScanPage.lookingAt}</span>,
          })}
        </h1>
        <p className="mx-auto mt-2 max-w-xl text-sm text-muted">
          {strings.newScanPage.pasteAnAddressADomainAUrlOrAHash}
        </p>

        <div className="relative mx-auto mt-6 max-w-2xl">
          <Input
            id="observable"
            value={raw}
            onChange={(event) => {
              setRaw(event.target.value);
              // Typing over a digest means the analyst moved on from the file.
              if (sample) setSample(null);
            }}
            placeholder={strings.newScanPage.n8888ExampleComHttpsExampleComPathA}
            autoFocus
            maxLength={2048}
            spellCheck={false}
            aria-label={strings.newScanPage.observableToAnalyse}
            className="h-14 rounded-xl px-5 text-center font-mono text-base shadow-md"
          />
        </div>

        {/* A sample, for the analyst who holds the file rather than its hash.
            The digest is computed here and fills the field above, so the file
            goes through the same classification and playbook machinery. */}
        <input
          ref={fileInput}
          type="file"
          className="hidden"
          onChange={(event) => {
            const file = event.target.files?.[0] ?? null;
            event.target.value = '';
            void chooseSample(file);
          }}
        />
        <div className="mx-auto mt-3 flex max-w-2xl items-center justify-center gap-2">
          {sample ? (
            <span className="flex items-center gap-2 rounded-pill border border-primary-border bg-primary-soft px-3 py-1 text-xs text-primary">
              <Paperclip className="h-3.5 w-3.5" aria-hidden />
              <span className="max-w-64 truncate font-medium" title={sample.name}>
                {sample.name}
              </span>
              <span className="text-faint">
                {fill(strings.newScanPage.valueKib, {
                  value: Math.max(1, Math.round(sample.size / 1024)),
                })}
              </span>
              <button
                type="button"
                aria-label={strings.newScanPage.removeTheSample}
                onClick={() => void chooseSample(null)}
                className="rounded-pill p-0.5 hover:bg-primary-border"
              >
                <X className="h-3 w-3" aria-hidden />
              </button>
            </span>
          ) : (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => fileInput.current?.click()}
              icon={<Paperclip className="h-3.5 w-3.5" aria-hidden />}
            >
              {strings.newScanPage.analyseAFileInstead}
            </Button>
          )}
        </div>

        {/* The detection tray: it reports what the backend made of the input,
            which is the one thing the analyst must confirm before running. */}
        <div className="mx-auto mt-3.5 flex min-h-8 max-w-2xl items-center justify-center">
          {previewQuery.isFetching && debounced ? (
            <Skeleton className="h-6 w-56 rounded-pill" />
          ) : preview ? (
            <div className="flex flex-wrap items-center justify-center gap-2 animate-fade-rise">
              <ObservableTypeBadge type={preview.type} />
              <code className="max-w-full [overflow-wrap:anywhere] rounded-pill border border-border bg-surface-sunken px-2.5 py-0.5 font-mono text-xs">
                {preview.value}
              </code>
              {preview.refanged ? <Badge tone="info">{strings.newScanPage.refanged}</Badge> : null}
              {preview.hash_algorithm ? (
                <Badge tone="neutral">{preview.hash_algorithm.toUpperCase()}</Badge>
              ) : null}
              {preview.is_private ? (
                <Badge tone="warning">{strings.newScanPage.nonRoutable}</Badge>
              ) : null}
              <TlpBadge
                tlp={preview.tlp}
                className="px-2.5 py-1 text-xs"
                title={strings.newScanPage.capsWhichSourcesMayRunAndWhoMayRead}
              />
              <select
                aria-label={strings.newScanPage.tlpLevelOfThisScan}
                title={strings.newScanPage.tlpLevelOfThisScan}
                value={tlp ?? preview.tlp}
                onChange={(event) => setTlp(event.target.value as Tlp)}
                className="h-7 rounded-md border border-border bg-surface-sunken px-1.5 text-xs focus:border-primary focus:outline-none"
              >
                {TLP_LEVELS.map((level) => (
                  <option key={level} value={level}>
                    {fill(strings.newScanPage.tlpLevel, { level: level.toUpperCase() })}
                  </option>
                ))}
              </select>
            </div>
          ) : previewError ? (
            <div className="w-full text-left">
              <ErrorBanner
                message={
                  previewError instanceof ApiError
                    ? previewError.message
                    : strings.newScanPage.theObservableCouldNotBeClassified
                }
                requestId={previewError instanceof ApiError ? previewError.requestId : undefined}
              />
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-center gap-1.5 text-xs text-faint">
              <span>{strings.newScanPage.try}</span>
              {EXAMPLES.map((example) => (
                <button
                  key={example}
                  type="button"
                  onClick={() => setRaw(example)}
                  className="rounded-pill border border-border bg-surface-raised px-2.5 py-0.5 font-mono text-xs text-muted transition-colors duration-fast ease-out hover:border-primary-border hover:text-primary"
                >
                  {example}
                </button>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* What the team just looked at. It fills the page before anything is
          typed, and it is the shortest path to the common case: the analyst
          wants the job they ran five minutes ago, not a new one. */}
      {!preview && !previewQuery.isFetching ? (
        <section className="mx-auto max-w-3xl animate-fade-rise">
          <p className="mb-2 flex items-center gap-1.5 px-1 text-[11px] font-semibold uppercase tracking-wide text-faint">
            <History className="h-3 w-3" aria-hidden />
            {strings.newScanPage.recentScans}
          </p>
          {recentQuery.isLoading ? (
            <div className="space-y-1.5">
              {Array.from({ length: 5 }).map((_, index) => (
                <Skeleton key={index} className="h-11 rounded-lg" />
              ))}
            </div>
          ) : (recentQuery.data?.items ?? []).length === 0 ? (
            <p className="px-1 text-xs text-faint">
              {strings.newScanPage.nothingYetTheTeamsScansAppearHereAs}
            </p>
          ) : (
            <ul className="space-y-1.5">
              {(recentQuery.data?.items ?? []).map((job) => (
                <li key={job.id}>
                  <Link
                    to={`/jobs/${job.id}`}
                    className="group flex items-center gap-3 rounded-lg border border-border bg-surface-raised px-3 py-2 transition-colors duration-fast ease-out hover:border-border-strong"
                  >
                    <span
                      className="min-w-0 flex-1 truncate text-left font-mono text-xs group-hover:text-primary"
                      title={job.observable_value}
                    >
                      {job.file_name ?? job.observable_value}
                    </span>
                    <span className="hidden shrink-0 sm:block">
                      <ObservableTypeBadge type={job.observable_type} />
                    </span>
                    <span className="w-28 shrink-0">
                      <VerdictBadge verdict={job.verdict} />
                    </span>
                    <span className="hidden w-24 shrink-0 text-right text-[11px] text-faint md:block">
                      {formatRelative(job.created_at)}
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>
      ) : null}

      {preview ? (
        <div className="space-y-4 animate-fade-rise">
          <Card
            title={strings.newScanPage.playbook}
            description={strings.newScanPage.aPresetPipelineForThisObservableType}
            icon={<Wand className="h-4 w-4" aria-hidden />}
            actions={
              playbook ? (
                <>
                  <Button
                    variant="ghost"
                    size="sm"
                    type="button"
                    loading={preferenceMutation.isPending}
                    onClick={() =>
                      preferenceMutation.mutate(
                        user?.default_playbook === playbook ? null : playbook,
                      )
                    }
                    icon={
                      user?.default_playbook === playbook ? (
                        <StarOff className="h-3.5 w-3.5" aria-hidden />
                      ) : (
                        <Star className="h-3.5 w-3.5" aria-hidden />
                      )
                    }
                  >
                    {user?.default_playbook === playbook
                      ? strings.newScanPage.notMyDefault
                      : strings.newScanPage.makeDefault}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    type="button"
                    onClick={() => choosePlaybook(null)}
                  >
                    {strings.common.clear}
                  </Button>
                </>
              ) : null
            }
          >
            {availablePlaybooks.length === 0 ? (
              <p className="text-sm text-muted">
                {fill(strings.newScanPage.noPlaybookAppliesToATypeObservable, {
                  type: preview.type,
                })}
              </p>
            ) : (
              <div
                role="radiogroup"
                aria-label={strings.newScanPage.playbook}
                className="grid gap-2.5 sm:grid-cols-2"
              >
                {availablePlaybooks.map((entry) => {
                  const entryPivots = entry.pivots ?? [];
                  const entryConnectors = entry.connectors ?? [];
                  return (
                    <SelectTile
                      key={entry.id}
                      multiple={false}
                      selected={playbook === entry.name}
                      onToggle={() => choosePlaybook(playbook === entry.name ? null : entry)}
                      title={entry.name}
                      description={entry.description}
                      aside={<TlpBadge tlp={entry.tlp} />}
                      badges={
                        <>
                          {user?.default_playbook === entry.name ? (
                            <Badge tone="primary">{strings.newScanPage.yourDefault}</Badge>
                          ) : null}
                          {entryPivots.length > 0 ? (
                            <Badge tone="warning">{strings.newScanPage.createsChildJobs}</Badge>
                          ) : null}
                          {entryConnectors.length > 0 ? (
                            <Badge tone="info">{strings.newScanPage.exportsResults}</Badge>
                          ) : null}
                        </>
                      }
                      footer={
                        <>
                          {fill(strings.newScanPage.countAnalyzerSCount2Count3, {
                            count: entry.analyzers.length,
                            count2:
                              entryConnectors.length > 0
                                ? fill(strings.newScanPage.countConnectorS, {
                                    count: entryConnectors.length,
                                  })
                                : '',
                            count3:
                              entryPivots.length > 0
                                ? fill(strings.newScanPage.countPivotS, {
                                    count: entryPivots.length,
                                  })
                                : '',
                          })}
                        </>
                      }
                    />
                  );
                })}
              </div>
            )}
          </Card>

          {/* The sources and the post-analysis steps are tuning, not the first decision: the
              playbook answers that. They stay one click away, closed by default. */}
          <details className="group rounded-lg border border-border bg-surface-raised">
            <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-3 text-sm font-medium marker:hidden">
              <Sparkles className="h-4 w-4 text-muted" aria-hidden />
              {strings.newScanPage.advancedSettings}
              <span className="ml-auto text-xs font-normal text-muted">
                {fill(strings.newScanPage.countAnalyzerSCount2, {
                  count: selected.length,
                  count2:
                    selectedConnectors.length + selectedPivots.length > 0
                      ? fill(strings.newScanPage.countAfterTheAnalysis, {
                          count: selectedConnectors.length + selectedPivots.length,
                        })
                      : '',
                })}
              </span>
              <ChevronDown
                className="h-4 w-4 text-muted transition-transform duration-base group-open:rotate-180"
                aria-hidden
              />
            </summary>
            <div className="space-y-4 border-t border-border-subtle p-3">
              <Card
                title={strings.common.analyzers}
                description={strings.newScanPage.onlyConfiguredAndEnabledSources}
                icon={<Sparkles className="h-4 w-4" aria-hidden />}
                actions={
                  compatible.length > 0 ? (
                    <>
                      <Badge tone={selected.length > 0 ? 'primary' : 'neutral'}>
                        {selected.length} / {compatible.length}
                      </Badge>
                      <Button
                        variant="ghost"
                        size="sm"
                        type="button"
                        onClick={() => setSelected(compatible.map((plugin) => plugin.name))}
                      >
                        {strings.newScanPage.all}
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        type="button"
                        onClick={() => setSelected([])}
                      >
                        {strings.newScanPage.none}
                      </Button>
                    </>
                  ) : null
                }
              >
                {pluginsQuery.isLoading ? (
                  <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                    {Array.from({ length: 6 }).map((_, index) => (
                      <Skeleton key={index} className="h-20 rounded-lg" />
                    ))}
                  </div>
                ) : compatible.length === 0 ? (
                  <div className="flex items-start gap-3 rounded-lg border border-warning-border bg-warning-soft p-3.5">
                    <CircleAlert className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden />
                    <div className="text-sm">
                      <p className="font-medium">
                        {strings.newScanPage.noAnalyzerIsReadyForThisObservable}
                      </p>
                      <p className="mt-1 text-xs text-muted">
                        {strings.newScanPage.anAdministratorMustConfigureAnApiKey}
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                    {compatible.map((plugin) => (
                      <SelectTile
                        key={plugin.name}
                        selected={selected.includes(plugin.name)}
                        onToggle={() => toggleIn(setSelected, plugin.name)}
                        title={plugin.label}
                        description={plugin.description}
                        badges={
                          plugin.free_tier ? (
                            <Badge tone="success">{strings.newScanPage.free}</Badge>
                          ) : null
                        }
                        aside={<TlpBadge tlp={plugin.effective_tlp} />}
                        footer={fill(strings.newScanPage.cacheCachettlseconds, {
                          cachettlseconds: formatTtl(plugin.cache_ttl_seconds),
                        })}
                      />
                    ))}
                  </div>
                )}

                {unavailable.length > 0 ? (
                  <details className="group mt-4 rounded-lg border border-border-subtle bg-surface-sunken px-3 py-2">
                    <summary className="cursor-pointer text-xs text-muted marker:text-faint">
                      {fill(strings.newScanPage.countCompatibleSourceSAreNot, {
                        count: unavailable.length,
                      })}
                    </summary>
                    <ul className="mt-2 space-y-1.5">
                      {unavailable.map((plugin) => (
                        <li key={plugin.name} className="text-xs text-muted">
                          <span className="font-medium text-content">{plugin.label}</span>
                          {' — '}
                          {plugin.missing_secrets.length > 0
                            ? fill(strings.newScanPage.missingCredentialMissingsecrets, {
                                missingsecrets: plugin.missing_secrets.join(', '),
                              })
                            : strings.newScanPage.disabledByAnAdministrator}
                        </li>
                      ))}
                    </ul>
                  </details>
                ) : null}
              </Card>

              {aiConnector || connectors.length > 0 || pivots.length > 0 ? (
                <Card
                  title={strings.newScanPage.afterTheAnalysis}
                  description={strings.newScanPage.optionalNothingHereRunsUnlessYouPick}
                  icon={<Send className="h-4 w-4" aria-hidden />}
                >
                  {aiConnector ? (
                    <fieldset
                      className={connectors.length > 0 || pivots.length > 0 ? 'mb-5' : undefined}
                    >
                      <legend className="field-label flex items-center gap-1.5">
                        <Sparkles className="h-3.5 w-3.5" aria-hidden />
                        {strings.newScanPage.askAnAiForASecondOpinion}
                      </legend>
                      <p className="mb-2.5 text-xs text-muted">
                        {strings.newScanPage.aLanguageModelReadsTheAnalyzer}
                      </p>
                      <div className="grid gap-2.5 sm:grid-cols-2">
                        <SelectTile
                          selected={selectedConnectors.includes(aiConnector.name)}
                          onToggle={() => toggleIn(setSelectedConnectors, aiConnector.name)}
                          title={strings.newScanPage.useAnLlmToExplainTheVerdict}
                          description={aiConnector.description}
                          aside={<TlpBadge tlp={aiConnector.effective_tlp} />}
                        />
                      </div>
                    </fieldset>
                  ) : null}

                  {connectors.length > 0 ? (
                    <fieldset className={pivots.length > 0 ? 'mb-5' : undefined}>
                      <legend className="field-label flex items-center gap-1.5">
                        <Send className="h-3.5 w-3.5" aria-hidden />
                        {strings.newScanPage.publishTheResult}
                      </legend>
                      <p className="mb-2.5 text-xs text-muted">
                        {strings.newScanPage.theObservableItsVerdictAndItsTags}
                      </p>
                      <div className="grid gap-2.5 sm:grid-cols-2">
                        {connectors.map((plugin) => (
                          <SelectTile
                            key={plugin.name}
                            selected={selectedConnectors.includes(plugin.name)}
                            onToggle={() => toggleIn(setSelectedConnectors, plugin.name)}
                            title={plugin.label}
                            description={plugin.description}
                            aside={<TlpBadge tlp={plugin.effective_tlp} />}
                            footer={
                              plugin.run_on_verdicts && plugin.run_on_verdicts.length > 0
                                ? fill(strings.newScanPage.onlyOnRunonverdicts, {
                                    runonverdicts: plugin.run_on_verdicts.join(', '),
                                  })
                                : undefined
                            }
                          />
                        ))}
                      </div>
                    </fieldset>
                  ) : null}

                  {pivots.length > 0 ? (
                    <fieldset>
                      <legend className="field-label flex items-center gap-1.5">
                        <GitBranch className="h-3.5 w-3.5" aria-hidden />
                        {strings.newScanPage.followTheResult}
                      </legend>
                      <p className="mb-2.5 text-xs text-muted">
                        {strings.newScanPage.aPivotAnalysesWhatItDerivesFromThis}
                      </p>
                      <div className="grid gap-2.5 sm:grid-cols-2">
                        {pivots.map((plugin) => (
                          <SelectTile
                            key={plugin.name}
                            selected={selectedPivots.includes(plugin.name)}
                            onToggle={() => toggleIn(setSelectedPivots, plugin.name)}
                            title={plugin.label}
                            description={plugin.description}
                            aside={<TlpBadge tlp={plugin.effective_tlp} />}
                            footer={fill(strings.newScanPage.upToMaxchildrenChildJobS, {
                              maxchildren: plugin.max_children ?? 1,
                              childplaybook: plugin.child_playbook
                                ? fill(strings.newScanPage.runningChildplaybook, {
                                    childplaybook: plugin.child_playbook,
                                  })
                                : '',
                            })}
                          />
                        ))}
                      </div>
                    </fieldset>
                  ) : null}
                </Card>
              ) : null}
            </div>
          </details>

          <Card title={strings.newScanPage.options} icon={<Tag className="h-4 w-4" aria-hidden />}>
            <Field
              label={strings.newScanPage.tags}
              htmlFor="tags"
              hint={strings.newScanPage.commaSeparatedTagsMakeTheJobEasierTo}
            >
              <Input
                id="tags"
                value={tagInput}
                onChange={(event) => setTagInput(event.target.value)}
                placeholder={strings.newScanPage.phishingIncident202604}
                maxLength={512}
              />
              {tags.length > 0 ? (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {tags.map((tag) => (
                    <Badge key={tag} tone="primary">
                      {tag}
                    </Badge>
                  ))}
                </div>
              ) : null}
            </Field>

            <Toggle
              checked={forceRescan}
              onChange={setForceRescan}
              label={
                <span className="flex items-center gap-1.5">
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden />
                  {strings.newScanPage.forceARefreshIgnoringTheCache}
                </span>
              }
              description={strings.newScanPage.everySelectedSourceIsQueriedAgainAnd}
            />
            {preview.proxy_profiles.length > 0 ? (
              <div className="mt-3 space-y-2">
                <Toggle
                  checked={throughProxy}
                  onChange={setThroughProxy}
                  label={strings.newScanPage.sendEveryRequestThroughAProxy}
                  description={strings.newScanPage.offByDefaultWhenOnThisAnalysis}
                />
                {throughProxy ? (
                  <fieldset className="ml-1 space-y-1.5">
                    <legend className="text-xs text-muted">
                      {strings.newScanPage.proxiesToUse}
                    </legend>
                    {preview.proxy_profiles.map((profile) => {
                      const blocked = preview.tlp.toUpperCase() === 'RED' && !profile.red_approved;
                      return (
                        <label
                          key={profile.name}
                          className={`flex items-center gap-2 text-sm ${blocked ? 'opacity-50' : ''}`}
                        >
                          <input
                            type="checkbox"
                            disabled={blocked}
                            checked={chosenProxies.includes(profile.name) && !blocked}
                            onChange={() => toggleIn(setChosenProxies, profile.name)}
                          />
                          {profile.name}
                          {profile.red_approved ? (
                            <Badge tone="warning">{strings.newScanPage.redApproved}</Badge>
                          ) : null}
                          {blocked ? (
                            <span className="text-xs text-muted">
                              {strings.newScanPage.notApprovedForTlpRed}
                            </span>
                          ) : null}
                        </label>
                      );
                    })}
                  </fieldset>
                ) : null}
              </div>
            ) : null}
          </Card>
        </div>
      ) : null}

      {preview ? (
        <ApiReproduction candidate={candidateFromForm()} isFile={sample !== null} />
      ) : null}

      {/* The action bar floats over the page so the count and the button are
          reachable without scrolling back, however long the source list is. */}
      {preview ? (
        <div className="fixed inset-x-0 bottom-0 z-20 px-4 pb-4 lg:pl-[calc(var(--sidebar-width)+2rem)] lg:pr-8">
          <div className="glass mx-auto flex max-w-3xl flex-wrap items-center justify-between gap-3 rounded-xl border border-border p-3 shadow-lg">
            <div className="min-w-0">
              <p className="text-sm">
                {playbook ? <span className="font-medium text-primary">{playbook}</span> : null}
                <span className={playbook ? 'text-muted' : 'font-medium'}>
                  {fill(
                    playbook
                      ? selected.length === 1
                        ? strings.newScanPage.countAnalyzerCount2Count3
                        : strings.newScanPage.countAnalyzersCount2Count3
                      : selected.length === 1
                        ? strings.newScanPage.countAnalyzerCount2Count32
                        : strings.newScanPage.countAnalyzersCount2Count32,
                    {
                      count: selected.length,
                      count2:
                        selectedConnectors.length > 0
                          ? fill(strings.newScanPage.countExportS, {
                              count: selectedConnectors.length,
                            })
                          : '',
                      count3:
                        selectedPivots.length > 0
                          ? fill(strings.newScanPage.countPivotS2, { count: selectedPivots.length })
                          : '',
                    },
                  )}
                </span>
              </p>
              {willSpawnChildren ? (
                <p className="mt-0.5 text-xs text-warning">
                  {strings.newScanPage.mayCreateChildJobsOnASuspiciousOr}
                </p>
              ) : null}
              {errors.analyzers || errors.observable || errors.tags ? (
                <p className="mt-0.5 text-xs text-danger" role="alert">
                  {errors.analyzers ?? errors.observable ?? errors.tags}
                </p>
              ) : null}
            </div>
            <Button
              type="submit"
              variant="primary"
              size="lg"
              disabled={!canSubmit}
              loading={submitMutation.isPending}
              icon={<Play className="h-4 w-4" aria-hidden />}
            >
              {strings.newScanPage.runTheAnalysis}
            </Button>
          </div>
        </div>
      ) : null}
    </form>
  );
}
