/** Exports made in the browser from the graph already loaded: JSON, CSV, PNG. */

import { strings } from '@/lib/i18n';
import type { InvGraph } from './api';
import { boxOf, type Positions } from './geometry';

const MAX_SIDE = 6000;

function save(blob: Blob, filename: string) {
  const href = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = href;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}

function fileName(title: string, extension: string): string {
  const slug = title.replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-|-$/g, '') || 'graph';
  return `${slug.slice(0, 60)}.${extension}`;
}

/** The JSON the import reads back, positions included. */
export function exportJson(graph: InvGraph, positions: Positions) {
  const body = {
    title: graph.investigation.title,
    tlp: graph.investigation.tlp,
    nodes: graph.nodes.map((node) => ({
      id: node.id,
      kind: node.kind,
      value: node.value,
      origin: node.origin,
      flag: node.flag,
      note: node.note,
      props: node.props,
      data: node.data,
      x: positions.get(node.id)?.x ?? node.x,
      y: positions.get(node.id)?.y ?? node.y,
    })),
    edges: graph.edges.map(({ id, source, target, relation, origin }) => ({
      id,
      source,
      target,
      relation,
      origin,
    })),
  };
  save(
    new Blob([JSON.stringify(body, null, 2)], { type: 'application/json' }),
    fileName(graph.investigation.title, 'json'),
  );
}

/** A cell a spreadsheet will not run as a formula. */
export function cell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${safe.replace(/"/g, '""')}"`;
}

function csv(rows: string[][]): Blob {
  return new Blob(['\ufeff', rows.map((row) => row.map(cell).join(',')).join('\r\n')], {
    type: 'text/csv;charset=utf-8',
  });
}

export function exportNodesCsv(graph: InvGraph) {
  const rows = graph.nodes.map((node) => [
    node.kind,
    node.value,
    node.flag ?? '',
    node.note,
    node.origin,
    node.created_at,
  ]);
  save(
    csv([['kind', 'value', 'flag', 'note', 'origin', 'created_at'], ...rows]),
    fileName(`${graph.investigation.title} nodes`, 'csv'),
  );
}

export function exportEdgesCsv(graph: InvGraph) {
  const values = new Map(graph.nodes.map((node) => [node.id, node.value]));
  const rows = graph.edges.map((edge) => [
    values.get(edge.source) ?? '',
    edge.relation,
    values.get(edge.target) ?? '',
    edge.origin,
  ]);
  save(
    csv([['source', 'relation', 'target', 'origin'], ...rows]),
    fileName(`${graph.investigation.title} relations`, 'csv'),
  );
}

/** Turn a copy of the drawing into an image of the whole graph, on the page's own background. */
export async function exportPng(copy: SVGSVGElement, positions: Positions, title: string) {
  if (positions.size === 0) throw new Error(strings.exporting.theGraphIsEmpty);
  const box = boxOf([...positions.values()]);
  const left = box.left - 110;
  const top = box.top - 50;
  const width = box.right - box.left + 220;
  const height = box.bottom - box.top + 110;
  const scale = Math.min(2, MAX_SIDE / Math.max(width, height));

  copy.querySelectorAll('[data-overlay]').forEach((item) => item.remove());
  copy.querySelector('[data-world]')?.removeAttribute('transform');
  // What is dimmed around a selection or a hover belongs to the screen, not to the image.
  copy
    .querySelectorAll('[data-node],[data-edge]')
    .forEach((item) => item.removeAttribute('opacity'));
  copy.removeAttribute('class');
  copy.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  copy.setAttribute('viewBox', `${left} ${top} ${width} ${height}`);
  copy.setAttribute('width', String(Math.round(width * scale)));
  copy.setAttribute('height', String(Math.round(height * scale)));
  copy.setAttribute('font-family', 'Inter, system-ui, sans-serif');
  // An image has no access to the page's theme: write the colours out.
  const theme = window.getComputedStyle(document.documentElement);
  const resolve = (name: string) => theme.getPropertyValue(name).trim() || '#888888';
  const source = new XMLSerializer()
    .serializeToString(copy)
    .replace(/var\((--[\w-]+)\)/g, (_, name: string) => resolve(name));

  const image = new Image();
  image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(source)}`;
  await image.decode();
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const context = canvas.getContext('2d');
  if (!context) throw new Error(strings.exporting.thisBrowserCannotDrawTheImage);
  context.fillStyle = resolve('--color-surface-sunken');
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.drawImage(image, 0, 0);
  const blob = await new Promise<Blob | null>((done) => canvas.toBlob(done, 'image/png'));
  if (!blob) throw new Error(strings.exporting.thisBrowserCannotWriteTheImage);
  save(blob, fileName(title, 'png'));
}
