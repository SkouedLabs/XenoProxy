/**
 * One investigation: the case graph and what surrounds it.
 *
 * This page owns the data, the selection and the node positions; the canvas, the
 * tables, the map and the panels are views of them. Right-click a node to choose a
 * scan or a flow; what it finds is written back as nodes and relations around it.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  FileDown,
  FileText,
  Filter,
  Keyboard,
  LayoutDashboard,
  Link2,
  Loader2,
  Map as MapIcon,
  Network,
  Plus,
  Search,
  SlidersHorizontal,
  Sparkles,
  Table2,
  Upload,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, Navigate, useNavigate, useParams, useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { useAuth } from '@/app/auth-context';
import {
  Badge,
  Button,
  Card,
  ErrorBanner,
  Field,
  Input,
  Segmented,
  Select,
  Skeleton,
} from '@/components/ui';
import { TlpBadge } from '@/components/ui/TlpBadge';
import { useToast } from '@/components/ui/Toast';
import { cn } from '@/lib/cn';
import {
  investigationsApi,
  messageOf,
  useInvestigationAvailability,
  type InvEdge,
  type InvGraph,
  type NodePatch,
  type PathResult,
} from './api';
import { Dialog } from '@/components/ui/Dialog';
import { fill, strings } from '@/lib/i18n';
import { exportEdgesCsv, exportJson, exportNodesCsv, exportPng } from './exporting';
import {
  activeRules,
  applyRules,
  DisplayForm,
  loadDisplay,
  NO_RULES,
  RulesPanel,
  storeDisplay,
  type RuleSet,
} from './filters';
import {
  forceLayout,
  hierarchyLayout,
  neighboursOf,
  place,
  type Point,
  type Positions,
} from './geometry';
import { GraphCanvas, type CanvasHandle, type MenuRequest } from './GraphCanvas';
import { GraphMap } from './GraphMap';
import { GraphTables } from './GraphTables';
import { ImportDialog } from './ImportDialog';
import { AssistantDrawer } from './AssistantDrawer';
import { colourOf, useCustomKinds } from './kinds';
import { NodeMenu } from './NodeMenu';
import { NotesView } from './NotesView';
import { OverviewView } from './OverviewView';
import { EdgePanel, NodePanel, RunsPanel, SelectionPanel, Suggestions } from './panels';
import { ShareButton } from './ShareDialog';

const POLL_MS = 3000;
const NONE: ReadonlySet<string> = new Set();

type ViewName = 'graph' | 'table' | 'map' | 'notes' | 'overview';
type PanelName = 'details' | 'runs';
/** Waiting for a click on another node. Without `from`, the first click gives it. */
type Mode = { type: 'relate' | 'path'; from: string[] } | null;

const VIEWS: ViewName[] = ['graph', 'table', 'map', 'notes', 'overview'];

export function InvestigationPage() {
  const { investigationId = '' } = useParams();
  const availability = useInvestigationAvailability();
  // Read before the graph is drawn, so a custom kind has its look from the start.
  const kinds = useCustomKinds();
  if (availability.isLoading || kinds.isLoading) return <Skeleton className="h-24" />;
  if (!availability.data?.enabled) return <Navigate to="/scan" replace />;
  // Another graph of the case is another page: no state carries over.
  return <Workspace key={investigationId} investigationId={investigationId} />;
}

function Workspace({ investigationId }: { investigationId: string }) {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const canWrite = can('jobs:write');
  const [assistant, setAssistant] = useState(false);
  const report = useMutation({
    mutationFn: () =>
      investigationsApi.report(investigationId, `xenoproxy-investigation-${investigationId}.html`),
    onError: (error) =>
      toast.error(strings.investigationPage.theReportWasNotCreated, messageOf(error)),
  });

  const graphKey = ['investigations', 'graph', investigationId];
  const graphQuery = useQuery({
    queryKey: graphKey,
    queryFn: () =>
      investigationsApi.graph(investigationId, queryClient.getQueryData<InvGraph>(graphKey)),
    refetchInterval: (query) =>
      query.state.data?.scans.some((scan) => !scan.finished) ||
      query.state.data?.flow_runs.some((run) => run.status === 'RUNNING')
        ? POLL_MS
        : false,
    staleTime: 0,
  });
  const graph = graphQuery.data;

  const asked = params.get('view') as ViewName | null;
  const view: ViewName = asked && VIEWS.includes(asked) ? asked : 'graph';
  const setView = (next: ViewName) =>
    setParams(next === 'graph' ? {} : { view: next }, { replace: true });

  const canvas = useRef<CanvasHandle | null>(null);
  const [positions, setPositions] = useState<Positions>(new Map());
  const [undo, setUndo] = useState<Positions | null>(null);
  const [chosen, setChosen] = useState<Set<string>>(() => {
    const node = params.get('node');
    return new Set(node ? [node] : []);
  });
  const [selectedEdge, setSelectedEdge] = useState<string | null>(null);
  const [panel, setPanel] = useState<PanelName>('details');
  const [menu, setMenu] = useState<MenuRequest | null>(null);
  const [mode, setMode] = useState<Mode>(null);
  const [relating, setRelating] = useState<{ sources: string[]; target: string } | null>(null);
  const [path, setPath] = useState<PathResult | null>(null);
  const [filter, setFilter] = useState('');
  const [hiddenKinds, setHiddenKinds] = useState<Set<string>>(new Set());
  const [adding, setAdding] = useState<{ at: Point | null } | null>(null);
  const [importing, setImporting] = useState<string | null>(null);
  const [help, setHelp] = useState(false);
  const [rules, setRules] = useState<RuleSet>(NO_RULES);
  const [ruling, setRuling] = useState(false);
  /** Only these nodes are shown, when set from the menu. */
  const [isolated, setIsolated] = useState<Set<string> | null>(null);
  const [display, setDisplay] = useState(loadDisplay);
  const [tuning, setTuning] = useState(false);
  // Read when nodes arrive, not a reason to place them again.
  const spacing = useRef(display.spacing);
  spacing.current = display.spacing;

  // Positions of new nodes are computed once, then kept: a refetch never shuffles the canvas.
  useEffect(() => {
    if (graph) setPositions((known) => place(graph, known, spacing.current));
  }, [graph]);

  const nodes = useMemo(() => graph?.nodes ?? [], [graph]);
  const byId = useMemo(() => new Map(nodes.map((node) => [node.id, node])), [nodes]);
  const kinds = useMemo(() => {
    const count = new Map<string, number>();
    for (const node of nodes) count.set(node.kind, (count.get(node.kind) ?? 0) + 1);
    return [...count.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [nodes]);
  const links = useMemo(() => neighboursOf(graph?.edges ?? []), [graph]);
  const visible = useMemo(
    () =>
      applyRules(nodes, links, rules).filter(
        (node) => !hiddenKinds.has(node.kind) && (!isolated || isolated.has(node.id)),
      ),
    [nodes, links, rules, hiddenKinds, isolated],
  );
  const edges = useMemo(() => {
    const shown = new Set(visible.map((node) => node.id));
    return (graph?.edges ?? []).filter((edge) => shown.has(edge.source) && shown.has(edge.target));
  }, [graph, visible]);
  // A selection never holds a node that is gone or filtered out.
  const selected = useMemo(
    () => new Set(visible.filter((node) => chosen.has(node.id)).map((node) => node.id)),
    [visible, chosen],
  );
  const selectedNodes = useMemo(
    () => visible.filter((node) => selected.has(node.id)),
    [visible, selected],
  );
  const pending = useMemo(
    () =>
      new Set(
        (graph?.scans ?? []).flatMap((scan) =>
          !scan.finished && scan.node_id ? [scan.node_id] : [],
        ),
      ),
    [graph],
  );
  const needle = filter.trim().toLowerCase();
  const focus = useMemo(() => {
    if (path?.found) return new Set(path.nodes);
    if (!needle) return null;
    return new Set(
      visible
        .filter((node) => `${node.value} ${node.note}`.toLowerCase().includes(needle))
        .map((node) => node.id),
    );
  }, [path, needle, visible]);
  const pathEdges = useMemo(() => new Set(path?.found ? path.edges : NONE), [path]);

  const refresh = () => queryClient.invalidateQueries({ queryKey: graphKey });
  const fail = (title: string) => (error: unknown) => toast.error(title, messageOf(error));

  /** Every small change goes the same way: call, then read the graph again. */
  const change = useMutation({
    mutationFn: (input: { run: () => Promise<unknown>; error: string; done?: () => void }) =>
      input.run(),
    onSuccess: (_, input) => {
      input.done?.();
      void refresh();
    },
    onError: (error, input) => fail(input.error)(error),
  });

  const addNode = useMutation({
    mutationFn: (body: { value: string; kind: string | null; x?: number; y?: number }) =>
      investigationsApi.addNode(investigationId, body),
    onSuccess: (node) => {
      setAdding(null);
      select([node.id]);
      if (!node.created) toast.info(strings.investigationPage.alreadyInTheGraph, node.value);
      void refresh();
    },
    onError: fail(strings.investigationPage.theNodeWasRefused),
  });

  const scan = useMutation({
    mutationFn: async (input: { ids: string[]; scanner: string }) => {
      const [first] = input.ids;
      if (input.ids.length === 1 && first) {
        const result = await investigationsApi.scan(investigationId, first, input.scanner);
        return result.already_running
          ? strings.investigationPage.alreadyRunningOnThisNode
          : strings.investigationPage.theResultJoinsTheGraphWhenItEnds;
      }
      const result = await investigationsApi.scanMany(
        investigationId,
        input.ids.slice(0, 100),
        input.scanner,
      );
      const over =
        input.ids.length > 100 ? strings.investigationPage.onlyTheFirst100NodesWereUsed : '';
      return fill(strings.investigationPage.launchedScansStartedRefusedNodesNot, {
        launched: result.launched,
        refused: result.refused,
        over,
      });
    },
    onSuccess: (detail, input) => {
      toast.success(input.scanner, detail);
      void refresh();
    },
    onError: fail(strings.investigationPage.theScanWasRefused),
  });

  const flow = useMutation({
    mutationFn: (input: { ids: string[]; flowId: string }) =>
      investigationsApi.startFlow(investigationId, input.flowId, input.ids.slice(0, 100)),
    onSuccess: (result) => {
      toast.success(
        strings.investigationPage.flowStarted,
        fill(strings.investigationPage.scanslaunchedScansForItsFirstSteps, {
          scanslaunched: result.scans_launched,
        }),
      );
      setPanel('runs');
      void refresh();
    },
    onError: fail(strings.investigationPage.theFlowWasRefused),
  });

  const findPath = useMutation({
    mutationFn: (input: { source: string; target: string }) =>
      investigationsApi.path(investigationId, input.source, input.target),
    onSuccess: (result) => {
      setPath(result.found ? result : null);
      if (!result.found)
        toast.info(
          strings.investigationPage.noPath,
          strings.investigationPage.theseTwoNodesAreNotConnectedYet,
        );
    },
    onError: fail(strings.investigationPage.thePathCouldNotBeComputed),
  });

  function select(ids: string[], additive = false) {
    setSelectedEdge(null);
    setChosen((current) => {
      if (!additive) return new Set(ids);
      const next = new Set(current);
      // Shift-click on a selected node takes it out; an area only ever adds.
      if (ids.length === 1 && next.has(ids[0] as string)) next.delete(ids[0] as string);
      else ids.forEach((id) => next.add(id));
      return next;
    });
    if (ids.length > 0) setPanel('details');
  }

  function onCanvasSelect(ids: string[], additive: boolean) {
    const [id] = ids;
    if (mode && id && ids.length === 1) {
      if (mode.from.length === 0) {
        setMode({ ...mode, from: [id] });
        return;
      }
      const sources = mode.from.filter((item) => item !== id);
      const [source] = sources;
      setMode(null);
      if (!source) return;
      if (mode.type === 'path') findPath.mutate({ source, target: id });
      else setRelating({ sources, target: id });
      return;
    }
    if (ids.length === 0 && !additive) setPath(null);
    select(ids, additive);
  }

  const save = useCallback(
    (moved: Positions) => {
      if (!canWrite || moved.size === 0) return;
      investigationsApi
        .savePositions(
          investigationId,
          [...moved].map(([id, point]) => ({ id, ...point })),
        )
        .catch((error: unknown) =>
          toast.error(strings.investigationPage.thePositionsWereNotSaved, messageOf(error)),
        );
    },
    [canWrite, investigationId, toast],
  );

  const onMove = useCallback(
    (moved: Positions, done: boolean) => {
      setPositions((known) => new Map([...known, ...moved]));
      if (done) save(moved);
    },
    [save],
  );

  function arrange(kind: 'force' | 'hierarchy') {
    const ids = selected.size > 1 ? [...selected] : visible.map((node) => node.id);
    const next =
      kind === 'force'
        ? forceLayout(graph?.edges ?? [], positions, ids, display.spacing)
        : hierarchyLayout(nodes, graph?.edges ?? [], positions, ids, display.spacing);
    setUndo(positions);
    setPositions(next);
    save(
      new Map(ids.flatMap((id) => (next.has(id) ? [[id, next.get(id) as Point] as const] : []))),
    );
    window.setTimeout(() => canvas.current?.fit(), 0);
  }

  function removeNodes(ids: string[]) {
    if (ids.length === 0 || !canWrite) return;
    const what =
      ids.length === 1
        ? `“${byId.get(ids[0] as string)?.value ?? ''}”`
        : fill(strings.investigationPage.countNodes, { count: ids.length });
    if (!window.confirm(fill(strings.investigationPage.deleteWhatAndTheRelationsAround, { what })))
      return;
    change.mutate({
      run: () => investigationsApi.removeNodes(investigationId, ids),
      error: strings.investigationPage.theNodesWereNotDeleted,
      done: () => setChosen(new Set()),
    });
  }

  function merge(keepId: string, ids: string[]) {
    const kept = byId.get(keepId);
    if (
      !kept ||
      !window.confirm(
        fill(strings.investigationPage.mergeCountNodesIntoValueThisCannotBe, {
          count: ids.length,
          value: kept.value,
        }),
      )
    )
      return;
    change.mutate({
      run: () =>
        investigationsApi.mergeNodes(
          investigationId,
          keepId,
          ids.filter((id) => id !== keepId),
        ),
      error: strings.investigationPage.theNodesWereNotMerged,
      done: () => setChosen(new Set([keepId])),
    });
  }

  const flag = (ids: string[], value: string | null) =>
    change.mutate({
      run: () => investigationsApi.flagNodes(investigationId, ids, value),
      error: strings.investigationPage.theFlagWasNotSaved,
    });

  const editEdge = (edge: InvEdge, relation: string, reverse: boolean) =>
    change.mutate({
      run: () => investigationsApi.patchEdge(investigationId, edge.id, { relation, reverse }),
      error: strings.investigationPage.theRelationWasNotChanged,
    });

  const removeEdge = (id: string) =>
    change.mutate({
      run: () => investigationsApi.removeEdge(investigationId, id),
      error: strings.investigationPage.theRelationWasNotDeleted,
      done: () => setSelectedEdge(null),
    });

  function copy(ids: string[]) {
    const text = ids.flatMap((id) => byId.get(id)?.value ?? []).join('\n');
    // Absent outside of a secure context, so an instance opened over plain HTTP says so.
    if (!navigator.clipboard) {
      toast.error(
        strings.investigationPage.theBrowserRefusedTheCopy,
        strings.investigationPage.theClipboardNeedsHttpsOrLocalhost,
      );
      return;
    }
    navigator.clipboard.writeText(text).then(
      () =>
        toast.success(
          strings.common.copied,
          ids.length === 1
            ? text
            : fill(strings.investigationPage.countValues, { count: ids.length }),
        ),
      () => toast.error(strings.investigationPage.theBrowserRefusedTheCopy),
    );
  }

  const around = (ids: string[]) => [
    ...new Set([...ids, ...ids.flatMap((id) => links.get(id) ?? [])]),
  ];

  function openNode(id: string) {
    select([id]);
    if (view === 'notes' || view === 'overview') setView('graph');
  }

  // Shortcuts, through a ref: the listeners are set once and always see the current state.
  const keys = useRef<{
    key: (event: KeyboardEvent) => void;
    paste: (event: ClipboardEvent) => void;
  }>();
  keys.current = {
    key: (event) => {
      if (event.key === 'Escape') {
        if (menu) setMenu(null);
        else if (mode || relating) {
          setMode(null);
          setRelating(null);
        } else if (path) setPath(null);
        else select([]);
        return;
      }
      if (view !== 'graph' && view !== 'table') return;
      const command = event.ctrlKey || event.metaKey;
      if (command && event.key.toLowerCase() === 'a') {
        event.preventDefault();
        select(visible.map((node) => node.id));
      } else if (command || event.altKey) return;
      else if (event.key === 'Delete') removeNodes([...selected]);
      else if (event.key === 'f') canvas.current?.fit();
      else if (event.key === 'z') canvas.current?.fitSelection();
      else if (event.key === 'n' && canWrite) {
        event.preventDefault();
        setAdding({ at: null });
      } else if (event.key === 'r' && canWrite) setMode({ type: 'relate', from: [...selected] });
      else if (event.key === 'e' && selected.size > 0) select(around([...selected]));
      else if (event.key === '?') setHelp(true);
    },
    paste: (event) => {
      const text = event.clipboardData?.getData('text/plain').trim();
      if (!canWrite || !text || view !== 'graph') return;
      event.preventDefault();
      if (text.includes('\n')) setImporting(text);
      else addNode.mutate({ value: text, kind: null });
    },
  };
  useEffect(() => {
    // Typing in a field, or a dialog on top, keeps its own keys.
    const elsewhere = (target: EventTarget | null) =>
      (target instanceof HTMLElement &&
        (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))) ||
      document.querySelector('dialog[open]') !== null;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' ? document.querySelector('dialog[open]') : elsewhere(event.target))
        return;
      keys.current?.key(event);
    };
    const onPaste = (event: ClipboardEvent) => {
      if (!elsewhere(event.target)) keys.current?.paste(event);
    };
    window.addEventListener('keydown', onKey);
    window.addEventListener('paste', onPaste);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('paste', onPaste);
    };
  }, []);

  const closeMenu = useCallback(() => setMenu(null), []);

  if (graphQuery.error && !graph) {
    return (
      <ErrorBanner
        message={messageOf(graphQuery.error)}
        onRetry={() => void graphQuery.refetch()}
      />
    );
  }
  if (!graph) return <Skeleton className="h-96" />;

  const running = graph.scans.filter((item) => !item.finished).length;
  const [only] = selectedNodes;
  const edge = graph.edges.find((item) => item.id === selectedEdge);
  const main = graph.graphs.find((item) => item.main);
  const isMain = !main || main.id === investigationId;

  return (
    <div className={cn(assistant && 'xl:pr-[25rem]')}>
      <Suggestions />
      <PageHeader
        breadcrumb={[strings.common.investigations, graph.investigation.title]}
        title={graph.investigation.title}
        description={graph.investigation.description || undefined}
        actions={
          <>
            <TlpBadge tlp={graph.investigation.tlp} />
            <Badge tone="warning">{strings.common.experimental}</Badge>
            <Link to="/investigations">
              <Button variant="ghost" size="sm">
                {strings.common.allInvestigations}
              </Button>
            </Link>
            <ShareButton
              investigationId={investigationId}
              isOwner={graph.investigation.is_owner}
              canWrite={canWrite}
              onLeft={() => navigate('/investigations')}
            />
            {can('jobs:export') ? (
              <Button
                size="sm"
                icon={<FileDown className="h-4 w-4" aria-hidden />}
                title={strings.investigationPage.theWholeCaseAsOneHtmlFile}
                loading={report.isPending}
                onClick={() => report.mutate()}
              >
                {strings.investigationPage.report}
              </Button>
            ) : null}
            <Button
              size="sm"
              variant="primary"
              icon={<Sparkles className="h-4 w-4" aria-hidden />}
              aria-expanded={assistant}
              onClick={() => setAssistant((open) => !open)}
            >
              {strings.common.assistant}
            </Button>
          </>
        }
      />

      <AssistantDrawer
        open={assistant}
        investigationId={investigationId}
        nodes={graph.nodes}
        selected={[...selected]}
        canWrite={canWrite}
        onClose={() => setAssistant(false)}
        onSelect={(ids) => {
          if (view !== 'graph' && view !== 'table') setView('graph');
          select(ids);
        }}
      />

      <GraphTabs
        graphs={graph.graphs}
        current={investigationId}
        canWrite={canWrite}
        onAdd={async (title) => {
          const created = await investigationsApi.addGraph(investigationId, title);
          navigate(`/investigations/${created.id}`);
        }}
        onRename={(title) =>
          change.mutate({
            run: () => investigationsApi.patch(investigationId, { title }),
            error: strings.investigationPage.theGraphWasNotRenamed,
          })
        }
        onDelete={
          isMain || !main
            ? undefined
            : async () => {
                await investigationsApi.remove(investigationId);
                navigate(`/investigations/${main.id}`);
              }
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Segmented
          label={strings.investigationPage.view}
          value={view}
          onChange={setView}
          options={[
            {
              value: 'graph',
              label: strings.investigationPage.graph,
              icon: <Network className="h-4 w-4" aria-hidden />,
            },
            {
              value: 'table',
              label: strings.investigationPage.table,
              icon: <Table2 className="h-4 w-4" aria-hidden />,
            },
            {
              value: 'map',
              label: strings.investigationPage.map,
              icon: <MapIcon className="h-4 w-4" aria-hidden />,
            },
            {
              value: 'notes',
              label: strings.common.analyses,
              icon: <FileText className="h-4 w-4" aria-hidden />,
            },
            {
              value: 'overview',
              label: strings.investigationPage.overview,
              icon: <LayoutDashboard className="h-4 w-4" aria-hidden />,
            },
          ]}
        />
        {view === 'notes' || view === 'overview' ? null : (
          <>
            {canWrite ? (
              <>
                <Button
                  size="sm"
                  variant="primary"
                  icon={<Plus className="h-4 w-4" aria-hidden />}
                  onClick={() => setAdding((open) => (open ? null : { at: null }))}
                >
                  {strings.investigationPage.addANode}
                </Button>
                <Button
                  size="sm"
                  icon={<Upload className="h-4 w-4" aria-hidden />}
                  onClick={() => setImporting('')}
                >
                  {strings.common.import}
                </Button>
              </>
            ) : null}
            {view === 'graph' ? (
              <>
                {canWrite ? (
                  <Button
                    size="sm"
                    icon={<Link2 className="h-4 w-4" aria-hidden />}
                    onClick={() => setMode({ type: 'relate', from: [...selected] })}
                  >
                    {strings.investigationPage.connect}
                  </Button>
                ) : null}
                <Select
                  className="h-8 w-36 text-xs"
                  aria-label={strings.investigationPage.arrangeTheNodes}
                  value=""
                  onChange={(event) => {
                    const next = event.target.value;
                    if (next === 'undo' && undo) {
                      setPositions(undo);
                      save(undo);
                      setUndo(null);
                    } else if (next === 'force' || next === 'hierarchy') arrange(next);
                  }}
                >
                  <option value="">{strings.investigationPage.arrange}</option>
                  <option value="force">{strings.investigationPage.byForces}</option>
                  <option value="hierarchy">{strings.investigationPage.inAHierarchy}</option>
                  {undo ? (
                    <option value="undo">{strings.investigationPage.undoTheLastOne}</option>
                  ) : null}
                </Select>
              </>
            ) : null}
            <Select
              className="h-8 w-32 text-xs"
              aria-label={strings.investigationPage.export}
              value=""
              onChange={(event) => {
                const next = event.target.value;
                if (next === 'json') exportJson(graph, positions);
                else if (next === 'nodes') exportNodesCsv(graph);
                else if (next === 'edges') exportEdgesCsv(graph);
                else if (next === 'png') {
                  const drawing = canvas.current?.drawing();
                  if (drawing) {
                    exportPng(drawing, positions, graph.investigation.title).catch(
                      (error: unknown) =>
                        toast.error(
                          strings.investigationPage.theImageWasNotMade,
                          error instanceof Error ? error.message : '',
                        ),
                    );
                  }
                }
              }}
            >
              <option value="">{strings.investigationPage.export2}</option>
              <option value="json">{strings.common.json}</option>
              <option value="nodes">{strings.investigationPage.nodesCsv}</option>
              <option value="edges">{strings.investigationPage.relationsCsv}</option>
              {view === 'graph' ? (
                <option value="png">{strings.investigationPage.imagePng}</option>
              ) : null}
            </Select>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-faint"
                aria-hidden
              />
              <Input
                className="h-8 w-44 pl-8 text-xs"
                placeholder={strings.investigationPage.findInThisGraph}
                aria-label={strings.investigationPage.findInThisGraph}
                value={filter}
                onChange={(event) => setFilter(event.target.value)}
              />
            </div>
            <Button
              size="sm"
              variant={activeRules(rules).length > 0 ? 'subtle' : 'secondary'}
              icon={<Filter className="h-4 w-4" aria-hidden />}
              aria-expanded={ruling}
              onClick={() => setRuling((open) => !open)}
            >
              {fill(strings.investigationPage.rulesCount, {
                count: activeRules(rules).length > 0 ? ` (${activeRules(rules).length})` : '',
              })}
            </Button>
            {view === 'graph' ? (
              <Button
                size="sm"
                variant="ghost"
                aria-label={strings.investigationPage.displaySettings}
                title={strings.investigationPage.displaySettings}
                icon={<SlidersHorizontal className="h-4 w-4" aria-hidden />}
                onClick={() => setTuning(true)}
              />
            ) : null}
            <Button
              size="sm"
              variant="ghost"
              aria-label={strings.investigationPage.keyboardShortcuts}
              title={strings.investigationPage.keyboardShortcuts}
              icon={<Keyboard className="h-4 w-4" aria-hidden />}
              onClick={() => setHelp(true)}
            />
          </>
        )}
        <span className="text-xs text-muted">
          {fill(strings.investigationPage.countNodesCount2Relations, {
            count: graph.nodes.length,
            count2: graph.edges.length,
          })}
        </span>
        {running > 0 ? (
          <Badge tone="info">
            <Loader2 className="h-3 w-3 animate-spin" aria-hidden />{' '}
            {fill(
              running > 1
                ? strings.investigationPage.runningScansRunning
                : strings.investigationPage.runningScanRunning,
              { running },
            )}
          </Badge>
        ) : null}
      </div>

      {view === 'notes' ? (
        <NotesView investigationId={investigationId} canWrite={canWrite} />
      ) : view === 'overview' ? (
        <OverviewView
          investigationId={investigationId}
          canWrite={canWrite}
          onOpen={(graphId, nodeId) => {
            if (graphId === investigationId) openNode(nodeId);
            else navigate(`/investigations/${graphId}?node=${nodeId}`);
          }}
        />
      ) : (
        <>
          <div
            className="mb-3 flex flex-wrap gap-1.5"
            role="group"
            aria-label={strings.investigationPage.kindsShown}
          >
            {kinds.map(([kind, count]) => (
              <button
                key={kind}
                type="button"
                aria-pressed={!hiddenKinds.has(kind)}
                onClick={() =>
                  setHiddenKinds((current) => {
                    const next = new Set(current);
                    if (!next.delete(kind)) next.add(kind);
                    return next;
                  })
                }
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-pill border border-border px-2 py-0.5 text-xs',
                  hiddenKinds.has(kind) ? 'opacity-40' : 'bg-surface-raised',
                )}
              >
                <span className="h-2 w-2 rounded-pill" style={{ background: colourOf(kind) }} />
                {kind} <span className="text-faint">{count}</span>
              </button>
            ))}
          </div>

          {ruling ? (
            <RulesPanel
              set={rules}
              shown={visible.length}
              total={nodes.length}
              onChange={setRules}
              onClose={() => setRuling(false)}
            />
          ) : null}
          {isolated ? (
            <Banner onCancel={() => setIsolated(null)}>
              {fill(strings.investigationPage.onlyCountOfCount2NodesAreShown, {
                count: visible.length,
                count2: nodes.length,
              })}
            </Banner>
          ) : null}

          {adding ? (
            <AddNode
              busy={addNode.isPending}
              onCancel={() => setAdding(null)}
              onAdd={(value, kind) => addNode.mutate({ value, kind, ...(adding.at ?? {}) })}
            />
          ) : null}

          {mode ? (
            <Banner onCancel={() => setMode(null)}>
              {mode.from.length === 0
                ? strings.investigationPage.clickTheFirstNode
                : fill(
                    mode.type === 'relate'
                      ? strings.investigationPage.nowClickTheNodeToRelateValueTo
                      : strings.investigationPage.nowClickTheNodeToFindAPathToFrom,
                    {
                      value:
                        mode.from.length === 1
                          ? (byId.get(mode.from[0] as string)?.value ?? '')
                          : fill(strings.investigationPage.countNodes, { count: mode.from.length }),
                    },
                  )}
            </Banner>
          ) : null}
          {path?.found ? (
            <Banner onCancel={() => setPath(null)}>
              {fill(strings.investigationPage.pathOfCountRelationsNodes, {
                count: path.edges.length,
                nodes: path.nodes.map((id) => byId.get(id)?.value ?? '?').join(' → '),
              })}
            </Banner>
          ) : null}

          <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_22rem]">
            <div className="min-w-0">
              {view === 'graph' ? (
                <GraphCanvas
                  ref={canvas}
                  nodes={visible}
                  edges={edges}
                  positions={positions}
                  selected={selected}
                  selectedEdge={selectedEdge}
                  pending={pending}
                  focus={focus}
                  pathEdges={pathEdges}
                  busy={change.isPending}
                  display={display}
                  {...(canWrite
                    ? {
                        onLink: (source: string, target: string) =>
                          setRelating({ sources: [source], target }),
                      }
                    : {})}
                  onSelect={onCanvasSelect}
                  onSelectEdge={(id) => {
                    setChosen(new Set());
                    setSelectedEdge(id);
                    setPanel('details');
                  }}
                  onMove={onMove}
                  onMenu={setMenu}
                  onClearMenu={closeMenu}
                >
                  {graph.nodes.length === 0 ? (
                    <p className="pointer-events-none absolute inset-0 grid place-items-center px-14 text-center text-sm text-muted">
                      {strings.investigationPage.emptyGraphAddTheFirstAssetOrPasteOne}
                    </p>
                  ) : null}
                  {menu ? (
                    <NodeMenu
                      key={`${menu.clientX}-${menu.clientY}-${menu.nodeIds.join()}`}
                      request={menu}
                      nodes={menu.nodeIds.flatMap((id) => byId.get(id) ?? [])}
                      edge={graph.edges.find((item) => item.id === menu.edgeId)}
                      investigationId={investigationId}
                      canWrite={canWrite}
                      onClose={closeMenu}
                      onScan={(scanner) => {
                        setMenu(null);
                        scan.mutate({ ids: menu.nodeIds, scanner });
                      }}
                      onFlow={(flowId) => {
                        setMenu(null);
                        flow.mutate({ ids: menu.nodeIds, flowId });
                      }}
                      onCopy={() => {
                        setMenu(null);
                        copy(menu.nodeIds);
                      }}
                      onRelate={() => {
                        setMenu(null);
                        setMode({ type: 'relate', from: menu.nodeIds });
                      }}
                      onPath={() => {
                        setMenu(null);
                        setMode({ type: 'path', from: menu.nodeIds });
                      }}
                      onMerge={() => {
                        setMenu(null);
                        setPanel('details');
                        toast.info(
                          strings.investigationPage.chooseTheNodeToKeep,
                          strings.investigationPage.inThePanelBesideTheGraphUnderMerge,
                        );
                      }}
                      onFlag={(value) => {
                        setMenu(null);
                        flag(menu.nodeIds, value);
                      }}
                      onAddHere={(at) => {
                        setMenu(null);
                        setAdding({ at });
                      }}
                      onDelete={() => {
                        setMenu(null);
                        removeNodes(menu.nodeIds);
                      }}
                      onNeighbours={() => {
                        setMenu(null);
                        select(around(menu.nodeIds));
                      }}
                      onIsolate={() => {
                        setMenu(null);
                        setIsolated(
                          new Set(menu.nodeIds.length === 1 ? around(menu.nodeIds) : menu.nodeIds),
                        );
                        window.setTimeout(() => canvas.current?.fit(), 0);
                      }}
                      onEnds={(item) => {
                        setMenu(null);
                        select([item.source, item.target]);
                      }}
                      onReverse={(item) => {
                        setMenu(null);
                        editEdge(item, item.relation, true);
                      }}
                      onDeleteEdge={(item) => {
                        setMenu(null);
                        removeEdge(item.id);
                      }}
                    />
                  ) : null}
                </GraphCanvas>
              ) : view === 'table' ? (
                <GraphTables
                  graph={graph}
                  nodes={focus ? visible.filter((node) => focus.has(node.id)) : visible}
                  edges={edges}
                  byId={byId}
                  selected={selected}
                  canWrite={canWrite}
                  onSelect={(ids) => select(ids)}
                  onOpen={openNode}
                  onOpenEdge={(id) => {
                    setChosen(new Set());
                    setSelectedEdge(id);
                    setPanel('details');
                  }}
                  onReverse={(item) => editEdge(item, item.relation, true)}
                  onDeleteEdge={removeEdge}
                />
              ) : (
                <GraphMap nodes={visible} selected={selected} onOpen={(ids) => select(ids)} />
              )}
            </div>

            <div className="min-w-0 space-y-3">
              <Segmented
                label={strings.investigationPage.sidePanel}
                value={panel}
                onChange={setPanel}
                options={[
                  { value: 'details', label: strings.investigationPage.details },
                  { value: 'runs', label: strings.investigationPage.runs },
                ]}
              />
              {relating ? (
                <RelationForm
                  key={`${relating.sources.join()}-${relating.target}`}
                  from={
                    relating.sources.length === 1
                      ? (byId.get(relating.sources[0] as string)?.value ?? '')
                      : fill(strings.investigationPage.countNodes, {
                          count: relating.sources.length,
                        })
                  }
                  to={byId.get(relating.target)?.value ?? ''}
                  busy={change.isPending}
                  onCancel={() => setRelating(null)}
                  onCreate={(relation) =>
                    change.mutate({
                      run: async () => {
                        for (const source of relating.sources) {
                          await investigationsApi.addEdge(investigationId, {
                            source_id: source,
                            target_id: relating.target,
                            relation,
                          });
                        }
                      },
                      error: strings.investigationPage.theRelationWasRefused,
                      done: () => setRelating(null),
                    })
                  }
                />
              ) : null}
              {panel === 'runs' ? (
                <RunsPanel
                  graph={graph}
                  byId={byId}
                  canWrite={canWrite}
                  onSelect={(id) => select([id])}
                  onStop={(runId) =>
                    change.mutate({
                      run: () => investigationsApi.stopFlow(investigationId, runId),
                      error: strings.investigationPage.theFlowWasNotStopped,
                    })
                  }
                />
              ) : selectedNodes.length > 1 ? (
                <SelectionPanel
                  nodes={selectedNodes}
                  canWrite={canWrite}
                  onSelect={(id) => select([id])}
                  onFlag={(value) => flag([...selected], value)}
                  onMerge={(keepId) => merge(keepId, [...selected])}
                  onCopy={() => copy([...selected])}
                  onRelate={() => {
                    setView('graph');
                    setMode({ type: 'relate', from: [...selected] });
                  }}
                  onDelete={() => removeNodes([...selected])}
                />
              ) : only ? (
                <NodePanel
                  key={only.id}
                  node={only}
                  graph={graph}
                  byId={byId}
                  canWrite={canWrite}
                  saving={change.isPending}
                  onSelect={(id) => select([id])}
                  onCopy={() => copy([only.id])}
                  onRelate={() => {
                    setView('graph');
                    setMode({ type: 'relate', from: [only.id] });
                  }}
                  onPath={() => {
                    setView('graph');
                    setMode({ type: 'path', from: [only.id] });
                  }}
                  onDelete={() => removeNodes([only.id])}
                  onPatch={(body: NodePatch, done) =>
                    change.mutate({
                      run: () => investigationsApi.patchNode(investigationId, only.id, body),
                      error: strings.investigationPage.theNodeWasNotChanged,
                      ...(done ? { done } : {}),
                    })
                  }
                />
              ) : edge ? (
                <EdgePanel
                  key={`${edge.id}-${edge.relation}`}
                  edge={edge}
                  byId={byId}
                  canWrite={canWrite}
                  onSelect={(id) => select([id])}
                  onSave={(relation, reverse) => editEdge(edge, relation, reverse)}
                  onDelete={() => removeEdge(edge.id)}
                />
              ) : (
                <Card title={strings.investigationPage.nothingSelected}>
                  <p className="text-sm text-muted">
                    {strings.investigationPage.rightClickANodeToRunAScanOrAFlow}
                  </p>
                </Card>
              )}
            </div>
          </div>
        </>
      )}

      {importing !== null ? (
        <ImportDialog
          investigationId={investigationId}
          initial={importing}
          onClose={() => setImporting(null)}
          onDone={() => {
            setImporting(null);
            void refresh();
          }}
        />
      ) : null}
      {tuning ? (
        <Dialog title={strings.investigationPage.displaySettings} onClose={() => setTuning(false)}>
          <DisplayForm
            display={display}
            onChange={(next) => {
              setDisplay(next);
              storeDisplay(next);
            }}
          />
        </Dialog>
      ) : null}
      {help ? <Shortcuts onClose={() => setHelp(false)} /> : null}
    </div>
  );
}

function Banner({ children, onCancel }: { children: React.ReactNode; onCancel: () => void }) {
  return (
    <div className="mb-3 flex items-center justify-between gap-3 rounded-lg border border-info-border bg-info-soft px-3 py-2 text-sm">
      <span className="min-w-0 [overflow-wrap:anywhere]">{children}</span>
      <Button
        size="sm"
        variant="ghost"
        aria-label={strings.common.cancel}
        icon={<X className="h-4 w-4" aria-hidden />}
        onClick={onCancel}
      />
    </div>
  );
}

function AddNode({
  busy,
  onAdd,
  onCancel,
}: {
  busy: boolean;
  onAdd: (value: string, kind: string | null) => void;
  onCancel: () => void;
}) {
  const [value, setValue] = useState('');
  const [kind, setKind] = useState('');
  return (
    <Card className="mb-3">
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          onAdd(value, kind.trim() || null);
        }}
      >
        <Field label={strings.common.value} htmlFor="node-value" className="mb-0 min-w-64 flex-1">
          <Input
            id="node-value"
            autoFocus
            value={value}
            maxLength={512}
            onChange={(event) => setValue(event.target.value)}
            placeholder={strings.investigationPage.exampleCom20301137UsernameAHash}
            required
          />
        </Field>
        <Field label={strings.common.kind} htmlFor="node-kind" className="mb-0 w-48">
          <Input
            id="node-kind"
            list="inv-kinds"
            value={kind}
            maxLength={32}
            placeholder={strings.investigationPage.detected}
            onChange={(event) => setKind(event.target.value)}
          />
        </Field>
        <Button type="submit" variant="primary" loading={busy}>
          {strings.common.add}
        </Button>
        <Button type="button" variant="ghost" onClick={onCancel}>
          {strings.common.cancel}
        </Button>
      </form>
    </Card>
  );
}

function RelationForm({
  from,
  to,
  busy,
  onCreate,
  onCancel,
}: {
  from: string;
  to: string;
  busy: boolean;
  onCreate: (relation: string) => void;
  onCancel: () => void;
}) {
  const [relation, setRelation] = useState('related_to');
  return (
    <Card title={strings.investigationPage.newRelation}>
      <p className="mb-2 text-xs text-muted [overflow-wrap:anywhere]">
        {from} → {to}
      </p>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          onCreate(relation.trim());
        }}
      >
        <Input
          autoFocus
          list="inv-relations"
          aria-label={strings.common.relation}
          value={relation}
          maxLength={64}
          required
          onChange={(event) => setRelation(event.target.value)}
        />
        <div className="mt-3 flex gap-2">
          <Button type="submit" variant="primary" size="sm" loading={busy}>
            {strings.common.create}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
            {strings.common.cancel}
          </Button>
        </div>
      </form>
    </Card>
  );
}

function GraphTabs({
  graphs,
  current,
  canWrite,
  onAdd,
  onRename,
  onDelete,
}: {
  graphs: { id: string; title: string; main: boolean }[];
  current: string;
  canWrite: boolean;
  onAdd: (title: string) => Promise<void>;
  onRename: (title: string) => void;
  onDelete: (() => Promise<void>) | undefined;
}) {
  const toast = useToast();
  const [form, setForm] = useState<{ type: 'add' | 'rename'; title: string } | null>(null);
  const active = graphs.find((item) => item.id === current);
  return (
    <div className="mb-3 flex flex-wrap items-center gap-1 border-b border-border-subtle pb-2 text-sm">
      <nav aria-label={strings.investigationPage.graphsOfThisCase} className="flex flex-wrap gap-1">
        {graphs.map((item) => (
          <Link
            key={item.id}
            to={`/investigations/${item.id}`}
            aria-current={item.id === current ? 'page' : undefined}
            title={item.title}
            className={cn(
              'max-w-56 truncate rounded-md px-2.5 py-1',
              item.id === current
                ? 'bg-primary-soft text-primary'
                : 'text-muted hover:bg-surface-hover',
            )}
          >
            {item.title}
          </Link>
        ))}
      </nav>
      {canWrite && form ? (
        <form
          className="flex gap-1.5"
          onSubmit={(event) => {
            event.preventDefault();
            const title = form.title.trim();
            if (form.type === 'rename') onRename(title);
            else
              onAdd(title).catch((error: unknown) =>
                toast.error(strings.investigationPage.theGraphWasRefused, messageOf(error)),
              );
            setForm(null);
          }}
        >
          <Input
            autoFocus
            className="h-8 w-48 text-xs"
            aria-label={strings.investigationPage.titleOfTheGraph}
            placeholder={strings.investigationPage.titleOfTheGraph}
            value={form.title}
            maxLength={160}
            required
            onChange={(event) => setForm({ ...form, title: event.target.value })}
          />
          <Button type="submit" size="sm" variant="primary">
            {form.type === 'add' ? strings.common.create : strings.investigationPage.rename}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={() => setForm(null)}>
            {strings.common.cancel}
          </Button>
        </form>
      ) : canWrite ? (
        <>
          <Button
            size="sm"
            variant="ghost"
            icon={<Plus className="h-4 w-4" aria-hidden />}
            onClick={() => setForm({ type: 'add', title: '' })}
          >
            {strings.investigationPage.newGraph}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => setForm({ type: 'rename', title: active?.title ?? '' })}
          >
            {strings.investigationPage.rename}
          </Button>
          {onDelete ? (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                if (
                  !window.confirm(
                    fill(strings.investigationPage.deleteTheGraphTitleTheRestOfTheCase, {
                      title: active?.title ?? '',
                    }),
                  )
                )
                  return;
                onDelete().catch((error: unknown) =>
                  toast.error(strings.investigationPage.theGraphWasNotDeleted, messageOf(error)),
                );
              }}
            >
              {strings.common.delete}
            </Button>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

const SHORTCUTS: [string, string][] = [
  [strings.investigationPage.rightClick, strings.investigationPage.scansFlowsAndActions],
  [
    strings.investigationPage.altDrag,
    strings.investigationPage.drawARelationToAnotherNodeOrDragThe,
  ],
  [strings.investigationPage.shiftClick, strings.investigationPage.addToOrTakeOutOfTheSelection],
  [strings.investigationPage.shiftDrag, strings.investigationPage.selectARectangle],
  [strings.investigationPage.ctrlA, strings.investigationPage.selectEverythingShown],
  [strings.investigationPage.ctrlV, strings.investigationPage.addThePastedValueSeveralLinesOpenThe],
  ['N', strings.investigationPage.addANode],
  ['R', strings.investigationPage.relateTheSelectionToAnotherNode],
  ['E', strings.investigationPage.extendTheSelectionToItsNeighbours],
  ['F', strings.investigationPage.fitTheWholeGraph],
  ['Z', strings.investigationPage.zoomToTheSelection],
  [strings.common.delete, strings.investigationPage.deleteTheSelection],
  [strings.investigationPage.escape, strings.investigationPage.closeCancelThenClearTheSelection],
];

function Shortcuts({ onClose }: { onClose: () => void }) {
  return (
    <Dialog title={strings.investigationPage.keyboardShortcuts} onClose={onClose}>
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
        {SHORTCUTS.map(([key, text]) => (
          <div key={key} className="contents">
            <dt className="font-mono text-xs">{key}</dt>
            <dd className="text-muted">{text}</dd>
          </div>
        ))}
      </dl>
    </Dialog>
  );
}
