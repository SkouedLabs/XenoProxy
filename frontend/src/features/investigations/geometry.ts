/** Positions, layouts and framing of the case graph. No React here. */

import type { InvEdge, InvGraph, InvNode } from './api';

export const WIDTH = 1200;
export const HEIGHT = 720;
export const RADIUS = 16;
export const MIN_ZOOM = 0.1;
export const MAX_ZOOM = 4;

export interface Point {
  x: number;
  y: number;
}

export interface View {
  k: number;
  x: number;
  y: number;
}

export type Positions = Map<string, Point>;

export function clamp(value: number, low: number, high: number): number {
  return Math.min(high, Math.max(low, value));
}

export function shorten(text: string, length = 26): string {
  return text.length > length ? `${text.slice(0, length - 1)}…` : text;
}

function hashOf(text: string): number {
  let h = 2166136261;
  for (let index = 0; index < text.length; index += 1) {
    h ^= text.charCodeAt(index);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function neighboursOf(edges: InvEdge[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const add = (from: string, to: string) => {
    const list = out.get(from);
    if (list) list.push(to);
    else out.set(from, [to]);
  };
  for (const edge of edges) {
    add(edge.source, edge.target);
    add(edge.target, edge.source);
  }
  return out;
}

const CELL = 200;
/** Beyond this distance two nodes ignore each other. */
const REACH = 2 * CELL;

/**
 * Push apart what overlaps, pull together what is linked. Only `movable` nodes move.
 *
 * Nodes are sorted into square cells on every round, so each one looks at the cells
 * around it and not at the whole graph: the cost follows the density, not the square
 * of the number of nodes.
 */
function relax(
  points: Positions,
  links: Map<string, string[]>,
  movable: string[],
  steps: number,
  spacing: number,
) {
  const step = 14 * spacing;
  const ids = [...points.keys()];
  const indexOf = new Map(ids.map((id, index) => [id, index]));
  const xs = new Float64Array(ids.length);
  const ys = new Float64Array(ids.length);
  ids.forEach((id, index) => {
    const point = points.get(id) as Point;
    xs[index] = point.x / spacing;
    ys[index] = point.y / spacing;
  });
  const moving = movable.map((id) => indexOf.get(id) as number);
  const linked = movable.map((id) => {
    const own = links.get(id) ?? [];
    return own.flatMap((other) => {
      const index = indexOf.get(other);
      // A hub needs a wider ring for its neighbours to stay readable.
      const degree = Math.max(own.length, links.get(other)?.length ?? 0);
      return index === undefined ? [] : [{ index, rest: 110 + 5 * Math.min(degree, 40) }];
    });
  });
  const movesX = new Float64Array(moving.length);
  const movesY = new Float64Array(moving.length);
  const limit = step / spacing;

  for (let round = 0; round < steps; round += 1) {
    const cooling = 1 - round / (steps + 1);
    const cells = new Map<number, number[]>();
    const cellOf = (x: number, y: number) => x * 1_000_003 + y;
    for (let index = 0; index < ids.length; index += 1) {
      const key = cellOf(
        Math.floor((xs[index] as number) / CELL),
        Math.floor((ys[index] as number) / CELL),
      );
      const cell = cells.get(key);
      if (cell) cell.push(index);
      else cells.set(key, [index]);
    }
    moving.forEach((me, slot) => {
      const x = xs[me] as number;
      const y = ys[me] as number;
      const column = Math.floor(x / CELL);
      const row = Math.floor(y / CELL);
      let fx = 0;
      let fy = 0;
      for (let across = column - 2; across <= column + 2; across += 1) {
        for (let down = row - 2; down <= row + 2; down += 1) {
          const cell = cells.get(cellOf(across, down));
          if (!cell) continue;
          for (const other of cell) {
            if (other === me) continue;
            const dx = x - (xs[other] as number);
            const dy = y - (ys[other] as number);
            const dist2 = Math.max(dx * dx + dy * dy, 36);
            if (dist2 > REACH * REACH) continue;
            const push = 14000 / (dist2 * Math.sqrt(dist2));
            fx += dx * push;
            fy += dy * push;
          }
        }
      }
      for (const { index, rest } of linked[slot] ?? []) {
        const dx = (xs[index] as number) - x;
        const dy = (ys[index] as number) - y;
        const dist = Math.max(Math.hypot(dx, dy), 1);
        const pull = ((dist - rest) * 0.05) / dist;
        fx += dx * pull;
        fy += dy * pull;
      }
      movesX[slot] = clamp(fx, -limit, limit) * cooling;
      movesY[slot] = clamp(fy, -limit, limit) * cooling;
    });
    moving.forEach((me, slot) => {
      xs[me] = (xs[me] as number) + (movesX[slot] as number);
      ys[me] = (ys[me] as number) + (movesY[slot] as number);
    });
  }
  movable.forEach((id, slot) => {
    const me = moving[slot] as number;
    points.set(id, { x: (xs[me] as number) * spacing, y: (ys[me] as number) * spacing });
  });
}

/**
 * Push apart the nodes that ended up on each other. Forces alone leave some: the
 * neighbours of a hub are all pulled to the same ring. Each pass only compares a node
 * with those of its cell and the cells around it.
 */
function separate(points: Positions, movable: string[], spacing: number) {
  const gap = 3 * RADIUS * spacing;
  const free = new Set(movable);
  for (let round = 0; round < 160; round += 1) {
    const cells = new Map<string, [string, Point][]>();
    let touched = 0;
    for (const [id, point] of points) {
      const key = `${Math.floor(point.x / gap)}:${Math.floor(point.y / gap)}`;
      const cell = cells.get(key);
      if (cell) cell.push([id, { ...point }]);
      else cells.set(key, [[id, { ...point }]]);
    }
    for (const [key, cell] of cells) {
      const [column = 0, row = 0] = key.split(':').map(Number);
      for (let x = column - 1; x <= column + 1; x += 1) {
        for (let y = row - 1; y <= row + 1; y += 1) {
          for (const [other, there] of cells.get(`${x}:${y}`) ?? []) {
            for (const [id, me] of cell) {
              // Each pair once.
              if (id >= other) continue;
              const share = (free.has(id) ? 1 : 0) + (free.has(other) ? 1 : 0);
              if (share === 0) continue;
              let dx = me.x - there.x;
              const dy = me.y - there.y;
              if (dx === 0 && dy === 0) dx = 0.01;
              const dist = Math.hypot(dx, dy);
              if (dist >= gap - 0.5) continue;
              touched += 1;
              const push = (gap - dist) / share / dist;
              if (free.has(id)) {
                me.x += dx * push;
                me.y += dy * push;
              }
              if (free.has(other)) {
                there.x -= dx * push;
                there.y -= dy * push;
              }
            }
          }
        }
      }
    }
    if (touched === 0) return;
    for (const cell of cells.values()) {
      for (const [id, point] of cell) if (free.has(id)) points.set(id, point);
    }
  }
}

/** Bounded work, whatever the size of the graph. */
function stepsFor(movable: number, all: number): number {
  return Math.round(clamp(3e7 / Math.max(movable * Math.min(all, 250), 1), 20, 320));
}

/** Place the nodes that have no position yet near what they are linked to, then relax them. */
export function place(graph: InvGraph, known: Positions, spacing = 1): Positions {
  const next: Positions = new Map();
  const links = neighboursOf(graph.edges);
  const fresh: string[] = [];
  for (const node of graph.nodes) {
    const kept = known.get(node.id);
    if (kept) next.set(node.id, kept);
    else if (node.x !== null && node.y !== null) next.set(node.id, { x: node.x, y: node.y });
    else fresh.push(node.id);
  }
  if (fresh.length === 0) return next;
  // Seed each new node around a neighbour already placed; what is linked to nothing
  // placed yet waits for the next pass, and lands near the centre at the end.
  let waiting = fresh;
  while (waiting.length > 0) {
    const later: string[] = [];
    for (const id of waiting) {
      const anchor = (links.get(id) ?? []).find((other) => next.has(other));
      if (!anchor) {
        later.push(id);
        continue;
      }
      seed(next, id, next.get(anchor) as Point, 90 * spacing);
    }
    if (later.length === waiting.length) {
      const [first, ...rest] = later;
      if (first !== undefined)
        seed(next, first, { x: WIDTH / 2, y: HEIGHT / 2 }, next.size ? 160 : 0);
      waiting = rest;
    } else waiting = later;
  }
  relax(next, links, fresh, Math.min(stepsFor(fresh.length, next.size), 140), spacing);
  separate(next, fresh, spacing);
  return next;
}

function seed(points: Positions, id: string, around: Point, distance: number) {
  const hash = hashOf(id);
  const angle = ((hash % 360) * Math.PI) / 180;
  const radius = distance + (hash % 40);
  points.set(id, {
    x: around.x + Math.cos(angle) * radius,
    y: around.y + Math.sin(angle) * radius,
  });
}

/** Lay the given nodes out again by forces; the others stay and keep their weight. */
export function forceLayout(
  edges: InvEdge[],
  current: Positions,
  ids: string[],
  spacing = 1,
): Positions {
  const next = new Map(current);
  const movable = ids.filter((id) => next.has(id));
  if (movable.length === current.size) {
    // Start from a disc, so a tangle of earlier positions does not survive.
    const radius = 40 * spacing * Math.sqrt(movable.length);
    movable.forEach((id, index) => {
      const angle = index * 2.399963;
      const distance = radius * Math.sqrt((index + 0.5) / movable.length);
      next.set(id, {
        x: WIDTH / 2 + Math.cos(angle) * distance,
        y: HEIGHT / 2 + Math.sin(angle) * distance,
      });
    });
  }
  relax(next, neighboursOf(edges), movable, stepsFor(movable.length, next.size), spacing);
  separate(next, movable, spacing);
  return next;
}

/** Rows from the starting assets down: each node sits under what led to it. */
export function hierarchyLayout(
  nodes: InvNode[],
  edges: InvEdge[],
  current: Positions,
  ids: string[],
  spacing = 1,
): Positions {
  const inside = new Set(ids.filter((id) => current.has(id)));
  const kept = edges.filter((edge) => inside.has(edge.source) && inside.has(edge.target));
  const links = neighboursOf(kept);
  const incoming = new Set(kept.map((edge) => edge.target));
  const order = nodes.filter((node) => inside.has(node.id));
  // What the analyst typed comes first, then what nothing points to, then the most linked.
  const rank = (node: InvNode) =>
    (node.origin.startsWith('scan:') ? 2 : 0) + (incoming.has(node.id) ? 1 : 0);
  const starts = [...order].sort(
    (a, b) => rank(a) - rank(b) || (links.get(b.id)?.length ?? 0) - (links.get(a.id)?.length ?? 0),
  );
  const seen = new Set<string>();
  const next = new Map(current);
  const column = 130 * spacing;
  const row = 130 * spacing;
  const perRow = 14;
  let left = 0;
  const placed: Positions = new Map();
  for (const start of starts) {
    if (seen.has(start.id)) continue;
    seen.add(start.id);
    let layer = [start.id];
    const layers: string[][] = [];
    while (layer.length > 0) {
      layers.push(layer);
      const below: string[] = [];
      for (const id of layer) {
        for (const other of links.get(id) ?? []) {
          if (seen.has(other)) continue;
          seen.add(other);
          below.push(other);
        }
      }
      layer = below;
    }
    // A very wide layer wraps on several lines instead of making the graph unreadable.
    const lines = layers.flatMap((items) => {
      const out: string[][] = [];
      for (let index = 0; index < items.length; index += perRow) {
        out.push(items.slice(index, index + perRow));
      }
      return out;
    });
    const width = Math.max(...lines.map((line) => line.length)) * column;
    lines.forEach((line, depth) => {
      const offset = left + (width - line.length * column) / 2;
      line.forEach((id, index) => {
        placed.set(id, { x: offset + (index + 0.5) * column, y: depth * row });
      });
    });
    left += width + column / 2;
  }
  if (placed.size === 0) return next;
  // Keep the block where the nodes were.
  const from = centreOf([...placed.values()]);
  const to = centreOf([...inside].map((id) => current.get(id) as Point));
  for (const [id, point] of placed) {
    next.set(id, { x: point.x - from.x + to.x, y: point.y - from.y + to.y });
  }
  return next;
}

export interface Box {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

export function boxOf(points: Point[]): Box {
  const box = { left: Infinity, top: Infinity, right: -Infinity, bottom: -Infinity };
  for (const { x, y } of points) {
    box.left = Math.min(box.left, x);
    box.top = Math.min(box.top, y);
    box.right = Math.max(box.right, x);
    box.bottom = Math.max(box.bottom, y);
  }
  return box;
}

function centreOf(points: Point[]): Point {
  const box = boxOf(points);
  return { x: (box.left + box.right) / 2, y: (box.top + box.bottom) / 2 };
}

/** A view that centres the given points and fills the canvas, with a margin. */
export function fitTo(points: Point[], maxZoom = 1.8): View {
  if (points.length === 0) return { k: 1, x: 0, y: 0 };
  const box = boxOf(points);
  const centre = centreOf(points);
  const k = clamp(
    Math.min(WIDTH / (box.right - box.left + 180), HEIGHT / (box.bottom - box.top + 160)),
    MIN_ZOOM,
    maxZoom,
  );
  return { k, x: WIDTH / 2 - centre.x * k, y: HEIGHT / 2 - centre.y * k };
}

/** Even-odd test, for the lasso and the rectangle alike. */
export function insidePolygon(point: Point, polygon: Point[]): boolean {
  let inside = false;
  for (let i = 0, j = polygon.length - 1; i < polygon.length; j = i, i += 1) {
    const a = polygon[i] as Point;
    const b = polygon[j] as Point;
    if (
      a.y > point.y !== b.y > point.y &&
      point.x < ((b.x - a.x) * (point.y - a.y)) / (b.y - a.y) + a.x
    )
      inside = !inside;
  }
  return inside;
}

/** Sideways offset of each relation, so two relations between the same nodes stay apart. */
export function bendsOf(edges: InvEdge[]): Map<string, number> {
  const groups = new Map<string, InvEdge[]>();
  for (const edge of edges) {
    const key =
      edge.source < edge.target ? `${edge.source}|${edge.target}` : `${edge.target}|${edge.source}`;
    const list = groups.get(key);
    if (list) list.push(edge);
    else groups.set(key, [edge]);
  }
  const out = new Map<string, number>();
  for (const list of groups.values()) {
    list.forEach((edge, index) => {
      const side = (index - (list.length - 1) / 2) * 34;
      out.set(edge.id, edge.source < edge.target ? side : -side);
    });
  }
  return out;
}
