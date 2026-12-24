/**
 * The drawing of the case graph: pan, zoom, select, drag.
 *
 * It holds the view only. What is selected and where the nodes are belong to the
 * page, because the table, the map and the panels share them. Shapes are styled with
 * attributes, not classes, so the PNG export can redraw this same tree elsewhere.
 */

import { BoxSelect, Lasso, Maximize, Minus, MousePointer2, Plus, ScanSearch } from 'lucide-react';
import { flushSync } from 'react-dom';
import {
  forwardRef,
  memo,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
  type RefObject,
} from 'react';

import { Button } from '@/components/ui';
import { fill, strings } from '@/lib/i18n';
import type { InvEdge, InvNode } from './api';
import type { Display } from './filters';
import {
  bendsOf,
  boxOf,
  clamp,
  fitTo,
  HEIGHT,
  insidePolygon,
  MAX_ZOOM,
  MIN_ZOOM,
  neighboursOf,
  RADIUS,
  shorten,
  WIDTH,
  type Point,
  type Positions,
  type View,
} from './geometry';
import { colourOf, flagColour, iconOf } from './kinds';

const CLICK_SLOP = 4;
const LABELS_UP_TO = 250;
const MINIMAP_FROM = 12;

type Tool = 'move' | 'rect' | 'lasso';

export interface MenuRequest {
  nodeIds: string[];
  /** Set when the click was on a relation. */
  edgeId?: string;
  clientX: number;
  clientY: number;
  /** Where in the drawing, for "add a node here". */
  world: Point;
}

export interface CanvasHandle {
  fit: () => void;
  fitSelection: () => void;
  /** A copy of the whole drawing, what is off the screen included. */
  drawing: () => SVGSVGElement | null;
}

interface CanvasProps {
  /** Nodes and relations left by the kind filters. */
  nodes: InvNode[];
  edges: InvEdge[];
  positions: Positions;
  selected: Set<string>;
  selectedEdge: string | null;
  /** Nodes with a scan in progress. */
  pending: Set<string>;
  /** When set, everything outside of it fades: a search, or a path. */
  focus: Set<string> | null;
  pathEdges: Set<string>;
  busy: boolean;
  display: Display;
  /** Absent for a reader: no relation can be drawn. */
  onLink?: (source: string, target: string) => void;
  onSelect: (ids: string[], additive: boolean) => void;
  onSelectEdge: (id: string) => void;
  onMove: (moved: Positions, done: boolean) => void;
  onMenu: (request: MenuRequest) => void;
  onClearMenu: () => void;
  children?: ReactNode;
}

type Drag =
  | { type: 'pan'; start: Point; origin: View; moved: boolean }
  | {
      type: 'node';
      id: string;
      from: Positions;
      world: Point;
      start: Point;
      moved: boolean;
      additive: boolean;
    }
  | { type: 'link'; id: string }
  | { type: 'area'; additive: boolean };

export const GraphCanvas = forwardRef<CanvasHandle, CanvasProps>(function GraphCanvas(props, ref) {
  const { nodes, edges, positions, selected, selectedEdge, pending, focus, pathEdges, display } =
    props;
  const svgRef = useRef<SVGSVGElement | null>(null);
  const drag = useRef<Drag | null>(null);
  const [view, setView] = useState<View>({ k: 1, x: 0, y: 0 });
  const [tool, setTool] = useState<Tool>('move');
  const [area, setArea] = useState<Point[] | null>(null);
  /** The end of the relation being drawn, under the pointer. */
  const [linkTo, setLinkTo] = useState<Point | null>(null);
  /** Draw everything, for the export; otherwise only what the view can show. */
  const [whole, setWhole] = useState(false);
  const margin = useMargin(svgRef);
  const [hover, setHover] = useState<{ id: string; x: number; y: number } | null>(null);

  const latest = useRef({ props, view });
  latest.current = { props, view };

  const pointsOf = (ids: Iterable<string>) =>
    [...ids].flatMap((id) => {
      const point = positions.get(id);
      return point ? [point] : [];
    });
  const fit = () => setView(fitTo(pointsOf(nodes.map((node) => node.id))));
  const fitSelection = () => {
    if (selected.size > 0) setView(fitTo(pointsOf(selected), 2.2));
  };
  useImperativeHandle(ref, () => ({
    fit,
    fitSelection,
    drawing: () => {
      flushSync(() => setWhole(true));
      const copy = svgRef.current?.cloneNode(true) as SVGSVGElement | undefined;
      setWhole(false);
      return copy ?? null;
    },
  }));

  // Frame the whole graph once, as soon as the nodes have a place.
  const framed = useRef(false);
  useEffect(() => {
    if (framed.current || positions.size === 0) return;
    framed.current = true;
    setView(fitTo([...positions.values()]));
  }, [positions]);

  const toView = useCallback((clientX: number, clientY: number): Point => {
    const matrix = svgRef.current?.getScreenCTM();
    if (!matrix) return { x: 0, y: 0 };
    return { x: (clientX - matrix.e) / matrix.a, y: (clientY - matrix.f) / matrix.d };
  }, []);

  const toWorld = useCallback(
    (clientX: number, clientY: number): Point => {
      const local = toView(clientX, clientY);
      const current = latest.current.view;
      return { x: (local.x - current.x) / current.k, y: (local.y - current.y) / current.k };
    },
    [toView],
  );

  // The wheel needs a non-passive listener to keep the page from scrolling under the graph.
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return undefined;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const local = toView(event.clientX, event.clientY);
      setView((current) => zoomAt(current, local, event.deltaY < 0 ? 1.12 : 1 / 1.12));
    };
    svg.addEventListener('wheel', onWheel, { passive: false });
    return () => svg.removeEventListener('wheel', onWheel);
  }, [toView]);

  const onNodeDown = useCallback(
    (event: ReactPointerEvent, id: string) => {
      if (event.button !== 0) return;
      event.stopPropagation();
      const { positions: points, selected: chosen, onClearMenu, onLink } = latest.current.props;
      onClearMenu();
      setHover(null);
      if (event.altKey && onLink) {
        drag.current = { type: 'link', id };
        setLinkTo(toWorld(event.clientX, event.clientY));
        svgRef.current?.setPointerCapture(event.pointerId);
        return;
      }
      // Dragging one node of a selection moves the whole selection.
      const group = chosen.has(id) ? [...chosen] : [id];
      const from: Positions = new Map();
      for (const item of group) {
        const point = points.get(item);
        if (point) from.set(item, point);
      }
      drag.current = {
        type: 'node',
        id,
        from,
        world: toWorld(event.clientX, event.clientY),
        start: { x: event.clientX, y: event.clientY },
        moved: false,
        additive: event.shiftKey || event.ctrlKey || event.metaKey,
      };
      svgRef.current?.setPointerCapture(event.pointerId);
    },
    [toWorld],
  );

  const onNodeMenu = useCallback(
    (event: ReactMouseEvent, id: string) => {
      event.preventDefault();
      event.stopPropagation();
      const { selected: chosen, onSelect, onMenu } = latest.current.props;
      const inSelection = chosen.has(id) && chosen.size > 1;
      if (!inSelection) onSelect([id], false);
      setHover(null);
      onMenu({
        nodeIds: inSelection ? [...chosen] : [id],
        clientX: event.clientX,
        clientY: event.clientY,
        world: toWorld(event.clientX, event.clientY),
      });
    },
    [toWorld],
  );

  const onNodeHover = useCallback((event: ReactPointerEvent | null, id: string) => {
    if (!event || drag.current) {
      setHover(null);
      return;
    }
    const box = svgRef.current?.getBoundingClientRect();
    if (box) setHover({ id, x: event.clientX - box.left, y: event.clientY - box.top });
  }, []);

  const onEdge = useCallback((id: string) => latest.current.props.onSelectEdge(id), []);

  const onEdgeMenu = useCallback(
    (event: ReactMouseEvent, id: string) => {
      event.preventDefault();
      event.stopPropagation();
      latest.current.props.onSelectEdge(id);
      setHover(null);
      latest.current.props.onMenu({
        nodeIds: [],
        edgeId: id,
        clientX: event.clientX,
        clientY: event.clientY,
        world: toWorld(event.clientX, event.clientY),
      });
    },
    [toWorld],
  );

  /** The node under a point of the drawing, the nearest one when they overlap. */
  function nodeAt(point: Point): string | undefined {
    let best: string | undefined;
    let distance = RADIUS + 8;
    for (const node of nodes) {
      const there = positions.get(node.id);
      if (!there) continue;
      const gap = Math.hypot(there.x - point.x, there.y - point.y);
      if (gap < distance) {
        distance = gap;
        best = node.id;
      }
    }
    return best;
  }

  function onBackgroundDown(event: ReactPointerEvent) {
    if (event.button !== 0) return;
    props.onClearMenu();
    svgRef.current?.setPointerCapture(event.pointerId);
    if (tool !== 'move' || event.shiftKey) {
      drag.current = { type: 'area', additive: event.shiftKey };
      setArea([toWorld(event.clientX, event.clientY)]);
      return;
    }
    drag.current = {
      type: 'pan',
      start: { x: event.clientX, y: event.clientY },
      origin: view,
      moved: false,
    };
  }

  function movedBy(event: ReactPointerEvent, current: Extract<Drag, { type: 'node' }>): Positions {
    const world = toWorld(event.clientX, event.clientY);
    const dx = world.x - current.world.x;
    const dy = world.y - current.world.y;
    return new Map([...current.from].map(([id, p]) => [id, { x: p.x + dx, y: p.y + dy }]));
  }

  function onPointerMove(event: ReactPointerEvent) {
    const current = drag.current;
    if (!current) return;
    if (current.type === 'link') {
      setLinkTo(toWorld(event.clientX, event.clientY));
      return;
    }
    if (current.type === 'area') {
      const world = toWorld(event.clientX, event.clientY);
      setArea((points) => {
        if (!points || points.length === 0) return points;
        return tool === 'lasso' ? [...points, world] : [points[0] as Point, world];
      });
      return;
    }
    if (Math.hypot(event.clientX - current.start.x, event.clientY - current.start.y) > CLICK_SLOP)
      current.moved = true;
    if (!current.moved) return;
    if (current.type === 'pan') {
      const from = toView(current.start.x, current.start.y);
      const to = toView(event.clientX, event.clientY);
      setView({
        k: current.origin.k,
        x: current.origin.x + to.x - from.x,
        y: current.origin.y + to.y - from.y,
      });
      return;
    }
    props.onMove(movedBy(event, current), false);
  }

  function onPointerUp(event: ReactPointerEvent) {
    const current = drag.current;
    drag.current = null;
    if (!current) return;
    if (current.type === 'link') {
      setLinkTo(null);
      const target = nodeAt(toWorld(event.clientX, event.clientY));
      if (target && target !== current.id) props.onLink?.(current.id, target);
      return;
    }
    if (current.type === 'area') {
      const polygon = area ? outlineOf(area, tool) : [];
      setArea(null);
      const inside = nodes.filter((node) => {
        const point = positions.get(node.id);
        return point !== undefined && insidePolygon(point, polygon);
      });
      props.onSelect(
        inside.map((node) => node.id),
        current.additive,
      );
      setTool('move');
      return;
    }
    if (current.type === 'pan') {
      if (!current.moved) props.onSelect([], false);
      return;
    }
    if (current.moved) props.onMove(movedBy(event, current), true);
    else props.onSelect([current.id], current.additive);
  }

  function onCancel() {
    const current = drag.current;
    drag.current = null;
    setArea(null);
    setLinkTo(null);
    // An interrupted drag puts the nodes back: nothing was saved.
    if (current?.type === 'node' && current.moved) props.onMove(current.from, false);
  }

  const zoomBy = (factor: number) =>
    setView((current) => zoomAt(current, { x: WIDTH / 2, y: HEIGHT / 2 }, factor));

  const links = useMemo(() => neighboursOf(edges), [edges]);
  const bends = useMemo(() => bendsOf(edges), [edges]);
  // A node deleted under the pointer never reports that the pointer left it.
  const hovered = hover ? nodes.find((node) => node.id === hover.id) : undefined;
  // The node under the pointer, else the one selected node, brings its neighbours forward.
  const centre = hovered?.id ?? (selected.size === 1 ? [...selected][0] : undefined);
  const near = useMemo(
    () => (centre ? new Set([centre, ...(links.get(centre) ?? [])]) : null),
    [centre, links],
  );
  // What the view can show, in the drawing's own units. The rest is not in the page at
  // all: on a large graph, the cost of a move is then the cost of what is on screen.
  const seen = {
    left: (-margin.x - view.x) / view.k - 90,
    right: (WIDTH + margin.x - view.x) / view.k + 90,
    top: (-margin.y - view.y) / view.k - 45,
    bottom: (HEIGHT + margin.y - view.y) / view.k + 45,
  };
  const inView = (a: Point, b: Point) =>
    whole ||
    (Math.max(a.x, b.x) >= seen.left &&
      Math.min(a.x, b.x) <= seen.right &&
      Math.max(a.y, b.y) >= seen.top &&
      Math.min(a.y, b.y) <= seen.bottom);
  const shown = new Set<string>();
  for (const node of nodes) {
    const point = positions.get(node.id);
    if (point && inView(point, point)) shown.add(node.id);
  }
  // Names over names cannot be read: with many nodes in view, only up close.
  const labels =
    display.labels === 'always' ||
    (display.labels === 'auto' &&
      (whole || (view.k >= 0.45 && (shown.size <= LABELS_UP_TO || view.k >= 1.2))));
  const relationLabels =
    display.relations === 'always' ||
    (display.relations === 'auto' && view.k >= 0.45 && (edges.length <= 25 || view.k >= 1.2));
  // Below this zoom an icon is a few pixels wide: the colour says as much.
  const icons = whole || view.k >= 0.45;
  const linkFrom = drag.current?.type === 'link' ? positions.get(drag.current.id) : undefined;
  const [alone] = selected.size === 1 ? [...selected] : [];
  const handle = alone && props.onLink ? positions.get(alone) : undefined;

  return (
    <div className="relative overflow-hidden rounded-lg border border-border bg-surface-sunken">
      <svg
        ref={svgRef}
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        className="block h-[68vh] min-h-[420px] w-full touch-none select-none"
        style={{ cursor: tool === 'move' ? 'grab' : 'crosshair' }}
        role="img"
        aria-label={fill(strings.graphCanvas.investigationGraphWithCountNodesAnd, {
          count: nodes.length,
          count2: edges.length,
        })}
        onPointerDown={onBackgroundDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onCancel}
        onContextMenu={(event) => {
          event.preventDefault();
          props.onMenu({
            nodeIds: [],
            clientX: event.clientX,
            clientY: event.clientY,
            world: toWorld(event.clientX, event.clientY),
          });
        }}
      >
        <defs>
          <marker
            id="inv-arrow"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="7"
            markerHeight="7"
            markerUnits="userSpaceOnUse"
            orient="auto-start-reverse"
          >
            <path d="M0 0 L10 5 L0 10 z" fill="var(--color-content-muted)" />
          </marker>
        </defs>
        <g data-world="" transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          {edges.map((edge) => {
            const from = positions.get(edge.source);
            const to = positions.get(edge.target);
            if (!from || !to || !inView(from, to)) return null;
            const onPath = pathEdges.has(edge.id);
            const adjacent = centre === edge.source || centre === edge.target;
            const strong = onPath || adjacent || selectedEdge === edge.id;
            const faded = focus
              ? !(focus.has(edge.source) && focus.has(edge.target))
              : near !== null && !adjacent;
            return (
              <EdgeLine
                key={edge.id}
                id={edge.id}
                relation={edge.relation}
                x1={from.x}
                y1={from.y}
                x2={to.x}
                y2={to.y}
                bend={bends.get(edge.id) ?? 0}
                strong={strong}
                highlighted={onPath || selectedEdge === edge.id}
                faded={faded && !strong}
                label={strong || (relationLabels && !faded)}
                onSelect={onEdge}
                onMenu={onEdgeMenu}
              />
            );
          })}
          {nodes.map((node) => {
            const point = positions.get(node.id);
            if (!point || !shown.has(node.id)) return null;
            const faded = focus ? !focus.has(node.id) : near !== null && !near.has(node.id);
            return (
              <NodeMark
                key={node.id}
                id={node.id}
                kind={node.kind}
                value={node.value}
                flag={node.flag}
                noted={node.note !== ''}
                x={point.x}
                y={point.y}
                selected={selected.has(node.id)}
                pending={pending.has(node.id)}
                opacity={faded ? (focus ? 0.2 : 0.45) : 1}
                label={labels || selected.has(node.id) || (!whole && hover?.id === node.id)}
                icon={icons}
                onDown={onNodeDown}
                onMenu={onNodeMenu}
                onHover={onNodeHover}
              />
            );
          })}
          {handle && alone ? (
            <g
              data-overlay=""
              data-link-handle=""
              transform={`translate(${handle.x + RADIUS + 11} ${handle.y})`}
              cursor="crosshair"
              onPointerDown={(event) => {
                if (event.button !== 0) return;
                event.stopPropagation();
                props.onClearMenu();
                drag.current = { type: 'link', id: alone };
                setLinkTo(toWorld(event.clientX, event.clientY));
                svgRef.current?.setPointerCapture(event.pointerId);
              }}
            >
              <title>{strings.graphCanvas.dragToAnotherNodeToRelateThem}</title>
              <circle r={7} fill="var(--color-primary)" />
              <path
                d="M-3.5 0H3.5M0 -3.5V3.5"
                stroke="var(--color-primary-content)"
                strokeWidth={1.6}
              />
            </g>
          ) : null}
          {linkFrom && linkTo ? (
            <line
              data-overlay=""
              x1={linkFrom.x}
              y1={linkFrom.y}
              x2={linkTo.x}
              y2={linkTo.y}
              stroke="var(--color-primary)"
              strokeWidth={2 / view.k}
              strokeDasharray={`${6 / view.k}`}
              pointerEvents="none"
            />
          ) : null}
          {area && area.length > 1 ? (
            <polygon
              data-overlay=""
              points={outlineOf(area, tool)
                .map((p) => `${p.x},${p.y}`)
                .join(' ')}
              fill="var(--color-primary)"
              fillOpacity={0.12}
              stroke="var(--color-primary)"
              strokeWidth={1.5 / view.k}
              strokeDasharray={`${5 / view.k}`}
            />
          ) : null}
        </g>
      </svg>

      {hovered && hover ? (
        <div
          className="pointer-events-none absolute z-10 max-w-72 rounded-md border border-border bg-surface-raised px-2.5 py-1.5 text-xs shadow-lg"
          style={{ left: hover.x + 14, top: hover.y + 14 }}
        >
          <p className="font-medium [overflow-wrap:anywhere]">{hovered.value}</p>
          <p className="text-muted">
            {fill(strings.graphCanvas.kindCountRelations, {
              kind: hovered.kind,
              count: links.get(hovered.id)?.length ?? 0,
            })}
          </p>
          {hovered.note ? <p className="mt-1 line-clamp-3 text-muted">{hovered.note}</p> : null}
        </div>
      ) : null}

      <div
        className="absolute left-2 top-2 flex flex-col gap-1"
        role="toolbar"
        aria-label={strings.graphCanvas.graphTools}
      >
        <ToolButton
          label={strings.graphCanvas.moveAndPan}
          active={tool === 'move'}
          onClick={() => setTool('move')}
        >
          <MousePointer2 className="h-4 w-4" aria-hidden />
        </ToolButton>
        <ToolButton
          label={strings.graphCanvas.selectARectangleOrShiftDrag}
          active={tool === 'rect'}
          onClick={() => setTool('rect')}
        >
          <BoxSelect className="h-4 w-4" aria-hidden />
        </ToolButton>
        <ToolButton
          label={strings.graphCanvas.selectWithALasso}
          active={tool === 'lasso'}
          onClick={() => setTool('lasso')}
        >
          <Lasso className="h-4 w-4" aria-hidden />
        </ToolButton>
        <ToolButton label={strings.common.zoomIn} onClick={() => zoomBy(1.25)}>
          <Plus className="h-4 w-4" aria-hidden />
        </ToolButton>
        <ToolButton label={strings.common.zoomOut} onClick={() => zoomBy(1 / 1.25)}>
          <Minus className="h-4 w-4" aria-hidden />
        </ToolButton>
        <ToolButton label={strings.graphCanvas.fitTheWholeGraph} onClick={fit}>
          <Maximize className="h-4 w-4" aria-hidden />
        </ToolButton>
        <ToolButton
          label={strings.graphCanvas.zoomToTheSelection}
          disabled={selected.size === 0}
          onClick={fitSelection}
        >
          <ScanSearch className="h-4 w-4" aria-hidden />
        </ToolButton>
      </div>

      {display.minimap && nodes.length >= MINIMAP_FROM ? (
        <Minimap nodes={nodes} positions={positions} view={view} onView={setView} />
      ) : null}
      {props.busy ? (
        <p className="absolute bottom-2 left-2 rounded-md bg-surface-raised px-2 py-1 text-xs text-muted">
          {strings.graphCanvas.saving}
        </p>
      ) : null}
      {props.children}
    </div>
  );
});

/**
 * How far the picture goes past the drawing area on each side: the area keeps its
 * proportions, so a wide screen shows more than WIDTH.
 */
function useMargin(ref: RefObject<SVGSVGElement>): Point {
  const [margin, setMargin] = useState<Point>({ x: WIDTH, y: HEIGHT });
  useEffect(() => {
    const svg = ref.current;
    if (!svg) return undefined;
    const observer = new ResizeObserver(() => {
      const { width, height } = svg.getBoundingClientRect();
      const scale = Math.min(width / WIDTH, height / HEIGHT);
      if (scale > 0)
        setMargin({ x: (width / scale - WIDTH) / 2, y: (height / scale - HEIGHT) / 2 });
    });
    observer.observe(svg);
    return () => observer.disconnect();
  }, [ref]);
  return margin;
}

function zoomAt(view: View, at: Point, factor: number): View {
  const k = clamp(view.k * factor, MIN_ZOOM, MAX_ZOOM);
  const ratio = k / view.k;
  return { k, x: at.x - (at.x - view.x) * ratio, y: at.y - (at.y - view.y) * ratio };
}

function outlineOf(area: Point[], tool: Tool): Point[] {
  if (tool === 'lasso') return area;
  const a = area[0];
  const b = area[area.length - 1];
  if (!a || !b) return [];
  return [a, { x: b.x, y: a.y }, b, { x: a.x, y: b.y }];
}

function ToolButton({
  label,
  active,
  disabled,
  onClick,
  children,
}: {
  label: string;
  active?: boolean;
  disabled?: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <Button
      size="sm"
      variant={active ? 'subtle' : 'secondary'}
      className="w-8 px-0"
      title={label}
      aria-label={label}
      aria-pressed={active}
      disabled={disabled}
      onClick={onClick}
    >
      {children}
    </Button>
  );
}

const NodeMark = memo(function NodeMark(props: {
  id: string;
  kind: string;
  value: string;
  flag: string | null;
  noted: boolean;
  x: number;
  y: number;
  selected: boolean;
  pending: boolean;
  opacity: number;
  label: boolean;
  icon: boolean;
  onDown: (event: ReactPointerEvent, id: string) => void;
  onMenu: (event: ReactMouseEvent, id: string) => void;
  onHover: (event: ReactPointerEvent | null, id: string) => void;
}) {
  const { id, kind, selected } = props;
  const colour = colourOf(kind);
  const flag = flagColour(props.flag);
  const Icon = iconOf(kind);
  return (
    <g
      data-node={id}
      transform={`translate(${props.x} ${props.y})`}
      opacity={props.opacity}
      cursor="pointer"
      onPointerDown={(event) => props.onDown(event, id)}
      onPointerEnter={(event) => props.onHover(event, id)}
      onPointerLeave={() => props.onHover(null, id)}
      onContextMenu={(event) => props.onMenu(event, id)}
    >
      {selected ? (
        <circle data-overlay="" r={RADIUS + 5} fill="var(--color-primary)" fillOpacity={0.25} />
      ) : null}
      {props.pending ? (
        <circle
          data-overlay=""
          r={RADIUS + 7}
          fill="none"
          stroke="var(--color-info)"
          strokeWidth={2}
          strokeDasharray="6 6"
        >
          <animateTransform
            attributeName="transform"
            type="rotate"
            from="0"
            to="360"
            dur="2s"
            repeatCount="indefinite"
          />
        </circle>
      ) : null}
      {/* An opaque base, so a relation never shows through the icon. */}
      <circle r={RADIUS} fill="var(--color-surface-raised)" />
      <circle
        r={RADIUS}
        fill={flag ?? colour}
        fillOpacity={flag ? 0.35 : 0.18}
        stroke={flag ?? colour}
        strokeWidth={selected || flag ? 3 : 1.75}
      />
      {props.icon ? (
        <Icon
          x={-9}
          y={-9}
          width={18}
          height={18}
          color={colour}
          strokeWidth={2}
          pointerEvents="none"
        />
      ) : null}
      {props.noted ? (
        <circle
          cx={RADIUS * 0.75}
          cy={-RADIUS * 0.75}
          r={4}
          fill="var(--color-warning)"
          stroke="var(--color-surface-sunken)"
          strokeWidth={1.5}
        />
      ) : null}
      {props.label ? (
        <text
          y={RADIUS + 14}
          textAnchor="middle"
          fontSize={11}
          fill="var(--color-content)"
          pointerEvents="none"
          paintOrder="stroke"
          stroke="var(--color-surface-sunken)"
          strokeWidth={3}
        >
          {shorten(props.value)}
        </text>
      ) : null}
    </g>
  );
});

const EdgeLine = memo(function EdgeLine(props: {
  id: string;
  relation: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  bend: number;
  strong: boolean;
  highlighted: boolean;
  faded: boolean;
  label: boolean;
  onSelect: (id: string) => void;
  onMenu: (event: ReactMouseEvent, id: string) => void;
}) {
  const { x1, y1, x2, y2, bend } = props;
  const length = Math.max(Math.hypot(x2 - x1, y2 - y1), 1);
  const normal = { x: -(y2 - y1) / length, y: (x2 - x1) / length };
  const control = { x: (x1 + x2) / 2 + normal.x * bend, y: (y1 + y2) / 2 + normal.y * bend };
  // The line stops at the circle's edge so the arrow head is visible.
  const reach = Math.max(Math.hypot(x2 - control.x, y2 - control.y), 1);
  const end = {
    x: x2 - ((x2 - control.x) / reach) * (RADIUS + 2),
    y: y2 - ((y2 - control.y) / reach) * (RADIUS + 2),
  };
  const path = `M${x1} ${y1}Q${control.x} ${control.y} ${end.x} ${end.y}`;
  return (
    <g
      data-edge={props.id}
      cursor="pointer"
      opacity={props.faded ? 0.25 : 1}
      onPointerDown={(event) => {
        if (event.button === 0) event.stopPropagation();
      }}
      onClick={() => props.onSelect(props.id)}
      onContextMenu={(event) => props.onMenu(event, props.id)}
    >
      <path d={path} fill="none" stroke="transparent" strokeWidth={12} />
      <path
        d={path}
        fill="none"
        stroke={props.highlighted ? 'var(--color-primary)' : 'var(--color-border-strong)'}
        strokeWidth={props.strong ? 2.2 : 1.3}
        markerEnd="url(#inv-arrow)"
      />
      {props.label ? (
        <text
          x={(x1 + x2) / 4 + control.x / 2}
          y={(y1 + y2) / 4 + control.y / 2 - 3}
          textAnchor="middle"
          fontSize={9}
          fill="var(--color-content-muted)"
          paintOrder="stroke"
          stroke="var(--color-surface-sunken)"
          strokeWidth={3}
          pointerEvents="none"
        >
          {props.relation}
        </text>
      ) : null}
    </g>
  );
});

function Minimap({
  nodes,
  positions,
  view,
  onView,
}: {
  nodes: InvNode[];
  positions: Positions;
  view: View;
  onView: (next: (view: View) => View) => void;
}) {
  const points = nodes.flatMap((node) => {
    const point = positions.get(node.id);
    return point
      ? [{ ...point, id: node.id, colour: flagColour(node.flag) ?? colourOf(node.kind) }]
      : [];
  });
  if (points.length === 0) return null;
  const box = boxOf(points);
  const pad = 80;
  const left = box.left - pad;
  const top = box.top - pad;
  const width = box.right - box.left + 2 * pad;
  const height = box.bottom - box.top + 2 * pad;
  const dot = Math.max(width, height) / 70;

  function centreOn(event: ReactPointerEvent<SVGSVGElement>) {
    const matrix = event.currentTarget.getScreenCTM();
    if (!matrix) return;
    const x = (event.clientX - matrix.e) / matrix.a;
    const y = (event.clientY - matrix.f) / matrix.d;
    onView((current) => ({
      k: current.k,
      x: WIDTH / 2 - x * current.k,
      y: HEIGHT / 2 - y * current.k,
    }));
  }

  return (
    <svg
      viewBox={`${left} ${top} ${width} ${height}`}
      className="absolute bottom-2 right-2 hidden h-28 w-44 cursor-pointer rounded-md border border-border bg-surface-raised opacity-90 sm:block"
      role="img"
      aria-label={strings.graphCanvas.overviewOfTheGraphClickToMoveTheView}
      onPointerDown={centreOn}
      onPointerMove={(event) => {
        if (event.buttons === 1) centreOn(event);
      }}
    >
      {points.map((point) => (
        <circle key={point.id} cx={point.x} cy={point.y} r={dot} fill={point.colour} />
      ))}
      <rect
        x={-view.x / view.k}
        y={-view.y / view.k}
        width={WIDTH / view.k}
        height={HEIGHT / view.k}
        fill="var(--color-primary)"
        fillOpacity={0.08}
        stroke="var(--color-primary)"
        strokeWidth={dot / 2}
      />
    </svg>
  );
}
