/** The right-click menu: scans and flows for one node or a selection, then the actions. */

import { useQuery } from '@tanstack/react-query';
import {
  ArrowLeftRight,
  Copy,
  Eye,
  GitMerge,
  Link2,
  Plus,
  Route as RouteIcon,
  Share2,
  Trash2,
  Workflow,
} from 'lucide-react';
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';

import { Badge, Input } from '@/components/ui';
import { cn } from '@/lib/cn';
import { fill, strings } from '@/lib/i18n';
import { investigationsApi, messageOf, type InvEdge, type InvNode } from './api';
import type { MenuRequest } from './GraphCanvas';
import { clamp, type Point } from './geometry';
import { FLAGS, INTERACTION_TONE } from './kinds';

export function NodeMenu({
  request,
  nodes,
  edge,
  investigationId,
  canWrite,
  onClose,
  onScan,
  onFlow,
  onCopy,
  onRelate,
  onPath,
  onMerge,
  onFlag,
  onAddHere,
  onDelete,
  onNeighbours,
  onIsolate,
  onEnds,
  onReverse,
  onDeleteEdge,
}: {
  request: MenuRequest;
  nodes: InvNode[];
  /** Set when the click was on a relation. */
  edge: InvEdge | undefined;
  investigationId: string;
  canWrite: boolean;
  onClose: () => void;
  onScan: (scanner: string) => void;
  onFlow: (flowId: string) => void;
  onCopy: () => void;
  onRelate: () => void;
  onPath: () => void;
  onMerge: () => void;
  onFlag: (flag: string | null) => void;
  onAddHere: (at: Point) => void;
  onDelete: () => void;
  onNeighbours: () => void;
  onIsolate: () => void;
  onEnds: (edge: InvEdge) => void;
  onReverse: (edge: InvEdge) => void;
  onDeleteEdge: (edge: InvEdge) => void;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [box, setBox] = useState<{ left: number; top: number }>({ left: 0, top: 0 });
  const { clientX, clientY } = request;

  // Positioned from the click, inside the graph's own box; again whenever the lists
  // that arrive later change its height.
  useLayoutEffect(() => {
    const own = ref.current;
    const parent = own?.parentElement;
    if (!own || !parent) return undefined;
    const update = () => {
      const outer = parent.getBoundingClientRect();
      setBox({
        left: clamp(clientX - outer.left, 4, Math.max(4, outer.width - own.offsetWidth - 4)),
        top: clamp(clientY - outer.top, 4, Math.max(4, outer.height - own.offsetHeight - 4)),
      });
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(own);
    return () => observer.disconnect();
  }, [clientX, clientY]);

  useEffect(() => {
    const onDown = (event: MouseEvent) => {
      if (!ref.current?.contains(event.target as Node)) onClose();
    };
    window.addEventListener('mousedown', onDown);
    return () => window.removeEventListener('mousedown', onDown);
  }, [onClose]);

  const single = nodes.length === 1 ? nodes[0] : undefined;
  return (
    <div
      ref={ref}
      role="menu"
      aria-label={strings.nodeMenu.graphActions}
      style={{ left: box.left, top: box.top }}
      className="absolute z-20 flex max-h-[62vh] w-80 flex-col overflow-hidden rounded-lg border border-border bg-surface-raised p-1.5 text-sm shadow-lg"
      onContextMenu={(event) => event.preventDefault()}
    >
      {edge ? (
        <>
          <p className="truncate px-2 py-1 text-xs font-semibold text-muted" title={edge.relation}>
            {fill(strings.nodeMenu.relationRelation, { relation: edge.relation })}
          </p>
          <Item icon={<Share2 className="h-4 w-4" aria-hidden />} onClick={() => onEnds(edge)}>
            {strings.nodeMenu.selectItsTwoNodes}
          </Item>
          {canWrite ? (
            <>
              <Item
                icon={<ArrowLeftRight className="h-4 w-4" aria-hidden />}
                onClick={() => onReverse(edge)}
              >
                {strings.nodeMenu.reverseTheDirection}
              </Item>
              <Item
                icon={<Trash2 className="h-4 w-4" aria-hidden />}
                onClick={() => onDeleteEdge(edge)}
                className="text-danger hover:bg-danger-soft"
              >
                {strings.nodeMenu.deleteTheRelation}
              </Item>
            </>
          ) : null}
        </>
      ) : nodes.length === 0 ? (
        canWrite ? (
          <Item
            icon={<Plus className="h-4 w-4" aria-hidden />}
            onClick={() => onAddHere(request.world)}
          >
            {strings.nodeMenu.addANodeHere}
          </Item>
        ) : (
          <p className="px-2 py-1.5 text-xs text-muted">{strings.nodeMenu.readOnly}</p>
        )
      ) : (
        <>
          <p
            className="shrink-0 truncate px-2 py-1 text-xs font-semibold text-muted"
            title={single?.value}
          >
            {single
              ? `${single.kind} · ${single.value}`
              : fill(strings.nodeMenu.countNodesSelected, { count: nodes.length })}
          </p>
          {canWrite ? (
            <Launcher
              investigationId={investigationId}
              nodes={nodes}
              onScan={onScan}
              onFlow={onFlow}
            />
          ) : null}
          <div className="shrink-0 border-t border-border-subtle pt-1">
            <Item icon={<Copy className="h-4 w-4" aria-hidden />} onClick={onCopy}>
              {single ? strings.nodeMenu.copyTheValue : strings.nodeMenu.copyTheValues}
            </Item>
            <Item icon={<Share2 className="h-4 w-4" aria-hidden />} onClick={onNeighbours}>
              {strings.nodeMenu.selectTheNeighboursToo}
            </Item>
            <Item icon={<Eye className="h-4 w-4" aria-hidden />} onClick={onIsolate}>
              {single
                ? strings.nodeMenu.showOnlyItAndItsNeighbours
                : strings.nodeMenu.showOnlyTheseNodes}
            </Item>
            {canWrite ? (
              <Item icon={<Link2 className="h-4 w-4" aria-hidden />} onClick={onRelate}>
                {strings.nodeMenu.relateToAnotherNode}
              </Item>
            ) : null}
            {single ? (
              <Item icon={<RouteIcon className="h-4 w-4" aria-hidden />} onClick={onPath}>
                {strings.nodeMenu.shortestPathTo}
              </Item>
            ) : canWrite ? (
              <Item icon={<GitMerge className="h-4 w-4" aria-hidden />} onClick={onMerge}>
                {strings.nodeMenu.mergeIntoOneNode}
              </Item>
            ) : null}
            {canWrite ? (
              <>
                <FlagRow current={single?.flag ?? null} onFlag={onFlag} />
                <Item
                  icon={<Trash2 className="h-4 w-4" aria-hidden />}
                  onClick={onDelete}
                  className="text-danger hover:bg-danger-soft"
                >
                  {single ? strings.nodeMenu.deleteTheNode : strings.nodeMenu.deleteTheseNodes}
                </Item>
              </>
            ) : null}
          </div>
        </>
      )}
    </div>
  );
}

export function FlagRow({
  current,
  onFlag,
}: {
  current: string | null;
  onFlag: (flag: string | null) => void;
}) {
  return (
    <div
      className="flex items-center gap-1.5 px-2 py-1.5"
      role="group"
      aria-label={strings.nodeMenu.flag}
    >
      <span className="mr-1 text-xs text-muted">{strings.nodeMenu.flag}</span>
      {FLAGS.map((flag) => (
        <button
          key={flag.name}
          type="button"
          title={flag.name}
          aria-label={fill(strings.nodeMenu.flagName, { name: flag.name })}
          aria-pressed={current === flag.name}
          onClick={() => onFlag(flag.name)}
          style={{ background: flag.colour }}
          className={cn(
            'h-4 w-4 rounded-pill focus-visible:shadow-focus focus-visible:outline-none',
            current === flag.name && 'ring-2 ring-content ring-offset-1 ring-offset-surface-raised',
          )}
        />
      ))}
      <button
        type="button"
        className="ml-1 text-xs text-muted hover:text-content"
        onClick={() => onFlag(null)}
      >
        {strings.nodeMenu.none}
      </button>
    </div>
  );
}

function Item({
  icon,
  onClick,
  className,
  children,
}: {
  icon: ReactNode;
  onClick: () => void;
  className?: string;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      role="menuitem"
      onClick={onClick}
      className={cn(
        'flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left hover:bg-surface-hover',
        className,
      )}
    >
      {icon} {children}
    </button>
  );
}

/** The two tabs, Scans and Flows, with one search box. */
export function Launcher({
  investigationId,
  nodes,
  onScan,
  onFlow,
}: {
  investigationId: string;
  nodes: InvNode[];
  onScan: (scanner: string) => void;
  onFlow: (flowId: string) => void;
}) {
  const [tab, setTab] = useState<'scans' | 'flows'>('scans');
  const [term, setTerm] = useState('');
  const [dry, setDry] = useState<string | null>(null);
  const ids = nodes.map((node) => node.id);
  const kinds = new Set(nodes.map((node) => node.kind));
  const scanners = useQuery({
    queryKey: ['investigations', 'scanners', investigationId, ids],
    queryFn: () => investigationsApi.scanners(investigationId, ids),
    staleTime: 10_000,
  });
  const flows = useQuery({
    queryKey: ['investigations', 'flows'],
    queryFn: investigationsApi.flows,
    staleTime: 30_000,
  });
  const needle = term.trim().toLowerCase();
  const found = (scanners.data ?? []).filter((item) =>
    `${item.label} ${item.name} ${item.description}`.toLowerCase().includes(needle),
  );
  const usable = (flows.data ?? []).filter(
    (flow) => kinds.has(flow.input_kind) && flow.name.toLowerCase().includes(needle),
  );

  return (
    <div className="flex min-h-0 flex-col">
      <div
        className="flex shrink-0 gap-1 px-1 pb-1"
        role="tablist"
        aria-label={strings.nodeMenu.whatToRun}
      >
        {(['scans', 'flows'] as const).map((item) => (
          <button
            key={item}
            type="button"
            role="tab"
            aria-selected={tab === item}
            onClick={() => setTab(item)}
            className={cn(
              'flex-1 rounded-md px-2 py-1 text-xs font-medium',
              tab === item ? 'bg-primary-soft text-primary' : 'text-muted hover:bg-surface-hover',
            )}
          >
            {item === 'scans' ? strings.common.scans : strings.common.flows}
          </button>
        ))}
      </div>
      <Input
        autoFocus
        className="mx-1 mb-1 h-8 w-auto shrink-0 text-xs"
        placeholder={tab === 'scans' ? strings.nodeMenu.findAScan : strings.nodeMenu.findAFlow}
        aria-label={tab === 'scans' ? strings.nodeMenu.findAScan : strings.nodeMenu.findAFlow}
        value={term}
        onChange={(event) => setTerm(event.target.value)}
      />
      <div className="min-h-16 flex-1 overflow-y-auto pb-1">
        {tab === 'scans' ? (
          <>
            {scanners.isLoading ? <Hint>{strings.nodeMenu.loadingTheScans}</Hint> : null}
            {scanners.error ? <Hint>{messageOf(scanners.error)}</Hint> : null}
            {scanners.data && found.length === 0 ? (
              <Hint>
                {needle
                  ? strings.nodeMenu.noScanMatches
                  : strings.nodeMenu.noScanAppliesToThisKindOfNode}
              </Hint>
            ) : null}
            {found.map((scanner) => (
              <button
                key={scanner.name}
                type="button"
                role="menuitem"
                disabled={!scanner.available}
                title={scanner.reason ?? scanner.description}
                onClick={() => onScan(scanner.name)}
                className="flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-50"
              >
                <span className="min-w-0">
                  <span className="block truncate" title={scanner.label}>
                    {scanner.label}
                  </span>
                  <span
                    className="block truncate text-[11px] text-faint"
                    title={scanner.reason ?? scanner.description}
                  >
                    {scanner.reason ?? scanner.description}
                  </span>
                </span>
                <span className="flex shrink-0 items-center gap-1">
                  {nodes.length > 1 && scanner.nodes !== undefined ? (
                    <span className="text-[11px] text-faint">×{scanner.nodes}</span>
                  ) : null}
                  <Badge tone={INTERACTION_TONE[scanner.interaction]}>{scanner.interaction}</Badge>
                </span>
              </button>
            ))}
          </>
        ) : (
          <>
            {flows.isLoading ? <Hint>{strings.nodeMenu.loadingTheFlows}</Hint> : null}
            {flows.error ? <Hint>{messageOf(flows.error)}</Hint> : null}
            {flows.data && usable.length === 0 ? (
              <Hint>
                {fill(strings.nodeMenu.noFlowStartsFromValue, { value: [...kinds].join(', ') })}
              </Hint>
            ) : null}
            {usable.map((flow) => (
              <div key={flow.id}>
                <div className="flex items-center gap-1 rounded-md hover:bg-surface-hover">
                  <button
                    type="button"
                    role="menuitem"
                    title={flow.description}
                    onClick={() => onFlow(flow.id)}
                    className="flex min-w-0 flex-1 items-center justify-between gap-2 px-2 py-1.5 text-left"
                  >
                    <span className="min-w-0 truncate" title={flow.name}>
                      {flow.name}
                    </span>
                    <span className="shrink-0 text-[11px] text-faint">
                      {fill(strings.nodeMenu.countSteps, { count: flow.steps.length })}
                    </span>
                  </button>
                  <button
                    type="button"
                    aria-expanded={dry === flow.id}
                    aria-label={fill(strings.nodeMenu.whatNameWouldRun, { name: flow.name })}
                    title={strings.nodeMenu.whatItWouldRun}
                    onClick={() => setDry(dry === flow.id ? null : flow.id)}
                    className="shrink-0 rounded-md p-1.5 text-muted hover:text-content"
                  >
                    <Eye className="h-3.5 w-3.5" aria-hidden />
                  </button>
                </div>
                {dry === flow.id ? (
                  <FlowDryRun investigationId={investigationId} flowId={flow.id} nodeIds={ids} />
                ) : null}
              </div>
            ))}
            <Link
              to="/investigations/flows"
              className="flex items-center gap-2 rounded-md px-2 py-1.5 text-xs text-primary hover:bg-surface-hover"
            >
              <Workflow className="h-3.5 w-3.5" aria-hidden /> {strings.nodeMenu.editTheFlows}
            </Link>
          </>
        )}
      </div>
    </div>
  );
}

/** What a flow would run on these nodes, without running it. */
function FlowDryRun({
  investigationId,
  flowId,
  nodeIds,
}: {
  investigationId: string;
  flowId: string;
  nodeIds: string[];
}) {
  const preview = useQuery({
    queryKey: ['investigations', 'flow-preview', investigationId, flowId, nodeIds],
    queryFn: () => investigationsApi.previewFlow(investigationId, flowId, nodeIds.slice(0, 100)),
    staleTime: 10_000,
  });
  if (preview.error) return <Hint>{messageOf(preview.error)}</Hint>;
  if (!preview.data) return <Hint>{strings.nodeMenu.readingTheFlow}</Hint>;
  const { nodes, input_kind: kind, steps } = preview.data;
  const depth = new Map<string, number>();
  for (const step of steps) depth.set(step.id, step.parent ? (depth.get(step.parent) ?? 0) + 1 : 0);
  return (
    <div className="mb-1 rounded-md bg-surface-sunken px-2 py-1.5 text-xs">
      <p className="mb-1 text-muted">
        {fill(
          nodes === 1
            ? strings.nodeMenu.startsOnNodesKindNode
            : strings.nodeMenu.startsOnNodesKindNodes,
          { nodes, kind },
        )}
      </p>
      <ul className="space-y-1">
        {steps.map((step) => (
          <li
            key={step.id}
            style={{ paddingLeft: 10 * (depth.get(step.id) ?? 0) }}
            className="flex items-center justify-between gap-2"
          >
            <span className="min-w-0">
              <span
                className={cn('block truncate', !step.available && 'text-danger')}
                title={step.label}
              >
                {step.label}
              </span>
              {step.reason ? (
                <span className="block text-[11px] text-faint">{step.reason}</span>
              ) : null}
            </span>
            <Badge tone={INTERACTION_TONE[step.interaction]}>{step.interaction}</Badge>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Hint({ children }: { children: ReactNode }) {
  return <p className="px-2 py-1.5 text-xs text-muted">{children}</p>;
}
