/** Located nodes on an offline world outline: no tile server learns what is looked at. */

import { useEffect, useMemo, useRef, useState } from 'react';

import { Button, EmptyState } from '@/components/ui';
import { fill, strings } from '@/lib/i18n';
import type { InvNode } from './api';
import { clamp } from './geometry';
import { colourOf, flagColour } from './kinds';
import { LAND_PATH } from './land';

interface Frame {
  x: number;
  y: number;
  width: number;
}

const WORLD: Frame = { x: 0, y: 0, width: 360 };

function coordinate(value: unknown, limit: number): number | null {
  const number = typeof value === 'string' && value.trim() ? Number(value) : value;
  return typeof number === 'number' && Math.abs(number) <= limit ? number : null;
}

function locate(node: InvNode): { x: number; y: number } | null {
  const lat = coordinate(node.data.lat ?? node.props.lat, 90);
  const lon = coordinate(node.data.lon ?? node.props.lon, 180);
  return lat === null || lon === null ? null : { x: lon + 180, y: 90 - lat };
}

function bounded(frame: Frame): Frame {
  const width = clamp(frame.width, 2, 360);
  return {
    width,
    x: clamp(frame.x, 0, 360 - width),
    y: clamp(frame.y, 0, 180 - width / 2),
  };
}

export function GraphMap({
  nodes,
  selected,
  onOpen,
}: {
  nodes: InvNode[];
  selected: Set<string>;
  onOpen: (ids: string[]) => void;
}) {
  // Several assets often share one place: one dot each place, with their number.
  const places = useMemo(() => {
    const out = new Map<string, { x: number; y: number; nodes: InvNode[] }>();
    for (const node of nodes) {
      const at = locate(node);
      if (!at) continue;
      const key = `${at.x.toFixed(2)}|${at.y.toFixed(2)}`;
      const place = out.get(key);
      if (place) place.nodes.push(node);
      else out.set(key, { ...at, nodes: [node] });
    }
    return [...out.entries()].map(([key, place]) => ({ key, ...place }));
  }, [nodes]);

  const [frame, setFrame] = useState<Frame>(() => {
    if (places.length === 0) return WORLD;
    const xs = places.map((place) => place.x);
    const ys = places.map((place) => place.y);
    const spread = Math.max(
      Math.max(...xs) - Math.min(...xs),
      2 * (Math.max(...ys) - Math.min(...ys)),
    );
    const width = clamp(spread * 1.6, 40, 360);
    return bounded({
      width,
      x: (Math.max(...xs) + Math.min(...xs)) / 2 - width / 2,
      y: (Math.max(...ys) + Math.min(...ys)) / 2 - width / 4,
    });
  });
  const svgRef = useRef<SVGSVGElement | null>(null);
  const drag = useRef<{ x: number; y: number; frame: Frame } | null>(null);

  const zoom = (factor: number, at?: { x: number; y: number }) =>
    setFrame((current) => {
      const width = clamp(current.width * factor, 2, 360);
      const point = at ?? { x: current.x + current.width / 2, y: current.y + current.width / 4 };
      const ratio = width / current.width;
      return bounded({
        width,
        x: point.x - (point.x - current.x) * ratio,
        y: point.y - (point.y - current.y) * ratio,
      });
    });

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return undefined;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const matrix = svg.getScreenCTM();
      if (!matrix) return;
      zoom(event.deltaY < 0 ? 1 / 1.2 : 1.2, {
        x: (event.clientX - matrix.e) / matrix.a,
        y: (event.clientY - matrix.f) / matrix.d,
      });
    };
    svg.addEventListener('wheel', onWheel, { passive: false });
    return () => svg.removeEventListener('wheel', onWheel);
  }, []);

  const unit = frame.width / 360;
  return (
    <div className="relative overflow-hidden rounded-lg border border-border bg-surface-sunken">
      <svg
        ref={svgRef}
        viewBox={`${frame.x} ${frame.y} ${frame.width} ${frame.width / 2}`}
        className="block h-[68vh] min-h-[420px] w-full cursor-grab touch-none select-none"
        role="img"
        aria-label={fill(strings.graphMap.worldMapWithCountPlaces, { count: places.length })}
        onPointerDown={(event) => {
          event.currentTarget.setPointerCapture(event.pointerId);
          drag.current = { x: event.clientX, y: event.clientY, frame };
        }}
        onPointerMove={(event) => {
          const from = drag.current;
          const scale = svgRef.current?.getScreenCTM()?.a;
          if (!from || !scale) return;
          setFrame(
            bounded({
              width: from.frame.width,
              x: from.frame.x - (event.clientX - from.x) / scale,
              y: from.frame.y - (event.clientY - from.y) / scale,
            }),
          );
        }}
        onPointerUp={() => {
          drag.current = null;
        }}
        onPointerCancel={() => {
          drag.current = null;
        }}
      >
        <path
          d={LAND_PATH}
          fill="var(--color-surface-overlay)"
          stroke="var(--color-border-strong)"
          strokeWidth={0.4 * unit}
        />
        {places.map((place) => {
          const first = place.nodes[0] as InvNode;
          const chosen = place.nodes.some((node) => selected.has(node.id));
          const colour = flagColour(first.flag) ?? colourOf(first.kind);
          const names = place.nodes.map((node) => node.value);
          return (
            <g
              key={place.key}
              data-place=""
              transform={`translate(${place.x} ${place.y}) scale(${unit})`}
              className="cursor-pointer"
              onPointerDown={(event) => event.stopPropagation()}
              onClick={() => onOpen(place.nodes.map((node) => node.id))}
            >
              <title>{names.join('\n')}</title>
              <circle
                r={5}
                fill={colour}
                fillOpacity={0.35}
                stroke={colour}
                strokeWidth={chosen ? 2 : 1}
              />
              <text y={11} textAnchor="middle" fontSize={5} fill="var(--color-content)">
                {names.length > 1
                  ? fill(strings.graphMap.countNodes, { count: names.length })
                  : names[0]}
              </text>
            </g>
          );
        })}
      </svg>
      {places.length === 0 ? (
        <div className="absolute inset-0 grid place-items-center bg-surface-sunken/80">
          <EmptyState
            title={strings.graphMap.noLocatedNode}
            description={strings.graphMap.runIpLocationOnAnAddressOrGiveANode}
          />
        </div>
      ) : null}
      <div className="absolute left-2 top-2 flex gap-1.5">
        <Button size="sm" aria-label={strings.common.zoomIn} onClick={() => zoom(1 / 1.5)}>
          +
        </Button>
        <Button size="sm" aria-label={strings.common.zoomOut} onClick={() => zoom(1.5)}>
          −
        </Button>
        <Button size="sm" onClick={() => setFrame(WORLD)}>
          {strings.graphMap.world}
        </Button>
      </div>
    </div>
  );
}
