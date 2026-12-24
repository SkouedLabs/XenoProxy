/**
 * Relation graph of an investigation.
 *
 * A radial layout: the subject sits at the centre and every other element is
 * placed on a ring by how many hops separate it from the subject, so what is
 * closest to the question is closest to the middle. The same relations are
 * available as a table underneath, because a drawing is not readable by
 * everyone and not searchable by anyone.
 */

import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import { Maximize2, Minus, Plus, RotateCcw } from 'lucide-react';

import { Badge } from '@/components/ui';
import { cn } from '@/lib/cn';
import { fill, strings } from '@/lib/i18n';
import type { GraphNode, RelationGraphData } from '../api';

const WIDTH = 960;
const HEIGHT = 640;
const RING = 105;
const MIN_ZOOM = 0.3;
const MAX_ZOOM = 4;
const MIN_SPACING = 0.6;
const MAX_SPACING = 2;
/** Pointer travel, in pixels, under which a press still counts as a click. */
const CLICK_SLOP = 4;

/** One colour per kind, taken from the theme so the graph follows light and dark. */
export const KIND_COLOUR: Record<string, string> = {
  ip: 'var(--color-primary)',
  analyzer: 'var(--color-primary)',
  pivot: 'var(--color-info)',
  tag: 'var(--color-content-muted)',
  detection: 'var(--color-danger)',
  domain: 'var(--color-info)',
  url: 'var(--color-info)',
  hash: 'var(--color-warning)',
  asn: 'var(--color-success)',
  prefix: 'var(--color-success)',
  country: 'var(--color-warning)',
  city: 'var(--color-warning)',
  certificate: 'var(--color-danger)',
  issuer: 'var(--color-danger)',
  cve: 'var(--color-danger)',
  registrar: 'var(--color-content-muted)',
  contact: 'var(--color-content-muted)',
  port: 'var(--color-content-faint)',
  technology: 'var(--color-content-faint)',
};

/** Kinds that would bury the rest when an address exposes dozens of them. */
const HIDDEN_BY_DEFAULT = new Set(['port', 'technology']);

interface Placed {
  node: GraphNode;
  x: number;
  y: number;
  hops: number;
}

interface Point {
  x: number;
  y: number;
}

interface View {
  /** Zoom factor. */
  k: number;
  /** Pan offset, in viewBox units. */
  x: number;
  y: number;
}

const RESET_VIEW: View = { k: 1, x: 0, y: 0 };

function clamp(value: number, low: number, high: number): number {
  return Math.min(high, Math.max(low, value));
}

function layout(graph: RelationGraphData, visible: Set<string>, spacing: number): Placed[] {
  const nodes = graph.nodes.filter((node) => visible.has(node.kind) || node.id === graph.root);
  const ids = new Set(nodes.map((node) => node.id));
  const adjacency = new Map<string, string[]>();
  for (const edge of graph.edges) {
    if (!ids.has(edge.source) || !ids.has(edge.target)) continue;
    adjacency.set(edge.source, [...(adjacency.get(edge.source) ?? []), edge.target]);
    adjacency.set(edge.target, [...(adjacency.get(edge.target) ?? []), edge.source]);
  }

  const hops = new Map<string, number>();
  const start = graph.root && ids.has(graph.root) ? graph.root : nodes[0]?.id;
  if (start) {
    hops.set(start, 0);
    const queue = [start];
    for (let index = 0; index < queue.length; index += 1) {
      const current = queue[index] as string;
      for (const next of adjacency.get(current) ?? []) {
        if (!hops.has(next)) {
          hops.set(next, (hops.get(current) ?? 0) + 1);
          queue.push(next);
        }
      }
    }
  }
  const outer = Math.max(0, ...hops.values()) + 1;

  const rings = new Map<number, GraphNode[]>();
  for (const node of nodes) {
    const ring = hops.get(node.id) ?? outer;
    rings.set(ring, [...(rings.get(ring) ?? []), node]);
  }

  const placed: Placed[] = [];
  for (const [ring, members] of rings) {
    // The cap scales with the spacing too, so the default layout is unchanged at 1.
    const radius = Math.min(ring * RING * spacing, (HEIGHT / 2 - 30) * spacing);
    members.forEach((node, index) => {
      const angle = (2 * Math.PI * index) / members.length - Math.PI / 2 + ring * 0.4;
      placed.push({
        node,
        hops: ring,
        x: WIDTH / 2 + (ring === 0 ? 0 : radius * 1.45 * Math.cos(angle)),
        y: HEIGHT / 2 + (ring === 0 ? 0 : radius * Math.sin(angle)),
      });
    });
  }
  return placed;
}

function shorten(label: string, max = 26): string {
  return label.length > max ? `${label.slice(0, max - 1)}…` : label;
}

type Gesture =
  | { kind: 'pan'; startX: number; startY: number; origin: View; moved: boolean }
  | { kind: 'node'; id: string; startX: number; startY: number; origin: Point; moved: boolean };

export function RelationGraph({ graph }: { graph: RelationGraphData }) {
  const kinds = useMemo(
    () => [...new Set(graph.nodes.map((node) => node.kind))].sort(),
    [graph.nodes],
  );
  const [visible, setVisible] = useState<Set<string>>(
    () => new Set(kinds.filter((kind) => !HIDDEN_BY_DEFAULT.has(kind))),
  );
  const [selected, setSelected] = useState<string | null>(null);
  const [spacing, setSpacing] = useState(1);
  const [view, setView] = useState<View>(RESET_VIEW);
  // Nodes the analyst moved by hand, in layout units. Everything else keeps its ring place.
  const [moved, setMoved] = useState<Record<string, Point>>({});
  const svgRef = useRef<SVGSVGElement>(null);
  const gesture = useRef<Gesture | null>(null);

  const placed = useMemo(() => layout(graph, visible, spacing), [graph, visible, spacing]);
  const positions = useMemo(() => {
    const map = new Map<string, Point>();
    for (const entry of placed) map.set(entry.node.id, moved[entry.node.id] ?? entry);
    return map;
  }, [placed, moved]);
  const byId = useMemo(() => new Map(placed.map((entry) => [entry.node.id, entry])), [placed]);
  const edges = graph.edges.filter((edge) => byId.has(edge.source) && byId.has(edge.target));
  const focus = selected ? byId.get(selected)?.node : undefined;

  // Screen pixels per viewBox unit. The SVG keeps its aspect ratio, so one width gives both axes.
  const pixelsPerUnit = () => {
    const rect = svgRef.current?.getBoundingClientRect();
    return rect && rect.width > 0 ? rect.width / WIDTH : 1;
  };

  // Native listener, because React's wheel handler is passive and cannot stop the page scrolling.
  useEffect(() => {
    const element = svgRef.current;
    if (!element) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const rect = element.getBoundingClientRect();
      const scale = rect.width > 0 ? rect.width / WIDTH : 1;
      const cursorX = (event.clientX - rect.left) / scale;
      const cursorY = (event.clientY - rect.top) / scale;
      const factor = Math.exp(-event.deltaY * 0.0015);
      setView((current) => {
        const k = clamp(current.k * factor, MIN_ZOOM, MAX_ZOOM);
        const ratio = k / current.k;
        return {
          k,
          x: cursorX - (cursorX - current.x) * ratio,
          y: cursorY - (cursorY - current.y) * ratio,
        };
      });
    };
    element.addEventListener('wheel', onWheel, { passive: false });
    return () => element.removeEventListener('wheel', onWheel);
  }, []);

  const zoomBy = (factor: number) =>
    setView((current) => {
      const k = clamp(current.k * factor, MIN_ZOOM, MAX_ZOOM);
      const ratio = k / current.k;
      const cx = WIDTH / 2;
      const cy = HEIGHT / 2;
      return { k, x: cx - (cx - current.x) * ratio, y: cy - (cy - current.y) * ratio };
    });

  const toggle = (kind: string) =>
    setVisible((current) => {
      const next = new Set(current);
      if (next.has(kind)) next.delete(kind);
      else next.add(kind);
      return next;
    });

  const onBackgroundDown = (event: ReactPointerEvent<SVGSVGElement>) => {
    if (event.button !== 0) return;
    gesture.current = {
      kind: 'pan',
      startX: event.clientX,
      startY: event.clientY,
      origin: view,
      moved: false,
    };
    event.currentTarget.setPointerCapture(event.pointerId);
  };

  const onNodeDown = (event: ReactPointerEvent<SVGGElement>, id: string) => {
    if (event.button !== 0) return;
    event.stopPropagation();
    const current = positions.get(id);
    if (!current) return;
    gesture.current = {
      kind: 'node',
      id,
      startX: event.clientX,
      startY: event.clientY,
      origin: { x: current.x, y: current.y },
      moved: false,
    };
    svgRef.current?.setPointerCapture(event.pointerId);
  };

  const onPointerMove = (event: ReactPointerEvent<SVGSVGElement>) => {
    const active = gesture.current;
    if (!active) return;
    const dxPx = event.clientX - active.startX;
    const dyPx = event.clientY - active.startY;
    if (!active.moved && Math.hypot(dxPx, dyPx) < CLICK_SLOP) return;
    active.moved = true;
    const unit = pixelsPerUnit();
    if (active.kind === 'pan') {
      const origin = active.origin;
      setView({ k: origin.k, x: origin.x + dxPx / unit, y: origin.y + dyPx / unit });
    } else {
      const { id, origin } = active;
      // A node moves in layout units, so the zoom has to be undone.
      const k = view.k;
      setMoved((current) => ({
        ...current,
        [id]: { x: origin.x + dxPx / unit / k, y: origin.y + dyPx / unit / k },
      }));
    }
  };

  const onPointerEnd = () => {
    const active = gesture.current;
    gesture.current = null;
    if (active?.kind === 'node' && !active.moved) {
      setSelected((current) => (current === active.id ? null : active.id));
    }
  };

  return (
    <div className="space-y-3">
      <div
        className="flex flex-wrap gap-1.5"
        role="group"
        aria-label={strings.relationGraph.elementKindsShown}
      >
        {kinds.map((kind) => {
          const on = visible.has(kind);
          return (
            <button
              key={kind}
              type="button"
              aria-pressed={on}
              onClick={() => toggle(kind)}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-pill border px-2 py-0.5 text-xs',
                on ? 'border-border-strong bg-surface-raised' : 'border-border text-faint',
              )}
            >
              <span
                aria-hidden
                className="h-2 w-2 rounded-pill"
                style={{ background: KIND_COLOUR[kind] ?? 'var(--color-content-muted)' }}
              />
              {kind}
            </button>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
        <div
          className="inline-flex items-center gap-1"
          role="group"
          aria-label={strings.relationGraph.zoom}
        >
          <button
            type="button"
            aria-label={strings.common.zoomOut}
            onClick={() => zoomBy(1 / 1.25)}
            className="rounded-md border border-border p-1 hover:bg-surface-raised"
          >
            <Minus className="h-3.5 w-3.5" aria-hidden />
          </button>
          <span className="w-12 text-center tabular-nums">{Math.round(view.k * 100)}%</span>
          <button
            type="button"
            aria-label={strings.common.zoomIn}
            onClick={() => zoomBy(1.25)}
            className="rounded-md border border-border p-1 hover:bg-surface-raised"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden />
          </button>
          <button
            type="button"
            aria-label={strings.relationGraph.fitTheView}
            onClick={() => setView(RESET_VIEW)}
            className="ml-1 inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 hover:bg-surface-raised"
          >
            <Maximize2 className="h-3.5 w-3.5" aria-hidden />
            {strings.relationGraph.fit}
          </button>
        </div>

        <label className="inline-flex items-center gap-2">
          {strings.relationGraph.spacing}
          <input
            type="range"
            min={MIN_SPACING}
            max={MAX_SPACING}
            step={0.05}
            value={spacing}
            onChange={(event) => setSpacing(Number(event.target.value))}
            className="w-32 accent-primary"
          />
        </label>

        <button
          type="button"
          onClick={() => {
            setMoved({});
            setSpacing(1);
            setView(RESET_VIEW);
          }}
          className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 hover:bg-surface-raised"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden />
          {strings.relationGraph.resetLayout}
        </button>
        <span className="text-faint">
          {strings.relationGraph.dragTheBackgroundToPanDragAnElement}
        </span>
      </div>

      <div className="overflow-hidden rounded-lg border border-border bg-surface-sunken">
        <svg
          ref={svgRef}
          viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
          className="block h-auto w-full touch-none select-none"
          role="group"
          aria-label={fill(strings.relationGraph.relationGraphWithCountElementsAnd, {
            count: placed.length,
            count2: edges.length,
          })}
          onPointerDown={onBackgroundDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerEnd}
          onPointerCancel={onPointerEnd}
        >
          <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
            {edges.map((edge) => {
              const from = positions.get(edge.source);
              const to = positions.get(edge.target);
              if (!from || !to) return null;
              const active = selected === edge.source || selected === edge.target;
              return (
                <line
                  key={`${edge.source}|${edge.target}|${edge.relation}`}
                  x1={from.x}
                  y1={from.y}
                  x2={to.x}
                  y2={to.y}
                  stroke="var(--color-border-strong)"
                  strokeWidth={(active ? 2 : 1) / view.k}
                  opacity={selected && !active ? 0.25 : 0.9}
                />
              );
            })}
            {placed.map(({ node }) => {
              const point = positions.get(node.id);
              if (!point) return null;
              const isRoot = node.id === graph.root;
              const colour = KIND_COLOUR[node.kind] ?? 'var(--color-content-muted)';
              return (
                <g
                  key={node.id}
                  transform={`translate(${point.x} ${point.y})`}
                  tabIndex={0}
                  role="button"
                  aria-label={`${node.kind} ${node.label}`}
                  aria-pressed={selected === node.id}
                  className="cursor-grab outline-none focus-visible:opacity-80 active:cursor-grabbing"
                  onPointerDown={(event) => onNodeDown(event, node.id)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault();
                      setSelected(selected === node.id ? null : node.id);
                    }
                  }}
                >
                  <title>{`${node.kind}: ${node.label}`}</title>
                  <circle
                    r={isRoot ? 13 : 8}
                    fill={colour}
                    stroke="var(--color-surface)"
                    strokeWidth={2}
                  />
                  <text
                    y={isRoot ? 28 : 20}
                    textAnchor="middle"
                    fontSize={11}
                    fill="var(--color-content)"
                    stroke="var(--color-surface-sunken)"
                    strokeWidth={3}
                    paintOrder="stroke"
                  >
                    {shorten(node.label)}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      {graph.truncated ? (
        <p className="text-xs text-warning">
          {strings.relationGraph.theGraphWasCappedAtItsSizeLimitSome}
        </p>
      ) : null}

      {focus ? (
        <div className="rounded-lg border border-border bg-surface p-3 text-sm">
          <div className="flex items-center gap-2">
            <Badge>{focus.kind}</Badge>
            <span className="break-all font-mono text-xs">{focus.label}</span>
          </div>
          {Object.keys(focus.data).length > 0 ? (
            <dl className="mt-2 grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
              {Object.entries(focus.data).map(([key, value]) => (
                <div key={key}>
                  <dt className="inline text-faint">{key}: </dt>
                  <dd className="inline break-all">{String(value)}</dd>
                </div>
              ))}
            </dl>
          ) : null}
        </div>
      ) : null}

      <details className="rounded-lg border border-border bg-surface p-3">
        <summary className="cursor-pointer text-sm font-medium">
          {fill(strings.relationGraph.relationsAsATableCount, { count: edges.length })}
        </summary>
        <div className="mt-3 max-h-96 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-faint">
              <tr>
                <th className="py-1 pr-3 font-medium">{strings.common.from}</th>
                <th className="py-1 pr-3 font-medium">{strings.common.relation}</th>
                <th className="py-1 pr-3 font-medium">{strings.common.to}</th>
                <th className="py-1 font-medium">{strings.common.source}</th>
              </tr>
            </thead>
            <tbody>
              {edges.map((edge) => (
                <tr
                  key={`${edge.source}|${edge.target}|${edge.relation}`}
                  className="border-t border-border-subtle"
                >
                  <td className="break-all py-1 pr-3 font-mono">
                    {byId.get(edge.source)?.node.label}
                  </td>
                  <td className="py-1 pr-3">{edge.relation.replace(/_/g, ' ')}</td>
                  <td className="break-all py-1 pr-3 font-mono">
                    {byId.get(edge.target)?.node.label}
                  </td>
                  <td className="py-1 text-muted">{edge.plugin ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
