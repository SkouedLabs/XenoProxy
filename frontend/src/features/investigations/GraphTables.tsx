/** The same graph as two tables. The node selection is the one of the canvas. */

import { ArrowLeftRight, Download, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';

import { Button, Input, Segmented } from '@/components/ui';
import { cn } from '@/lib/cn';
import { formatRelative } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import type { InvEdge, InvGraph, InvNode } from './api';
import { exportEdgesCsv, exportNodesCsv } from './exporting';
import { neighboursOf } from './geometry';
import { colourOf, flagColour, originOf } from './kinds';

const PAGE = 100;

type NodeColumn = 'kind' | 'value' | 'links' | 'origin' | 'created_at';

export function GraphTables({
  graph,
  nodes,
  edges,
  byId,
  selected,
  canWrite,
  onSelect,
  onOpen,
  onOpenEdge,
  onReverse,
  onDeleteEdge,
}: {
  graph: InvGraph;
  nodes: InvNode[];
  edges: InvEdge[];
  byId: Map<string, InvNode>;
  selected: Set<string>;
  canWrite: boolean;
  onSelect: (ids: string[]) => void;
  onOpen: (id: string) => void;
  onOpenEdge: (id: string) => void;
  onReverse: (edge: InvEdge) => void;
  onDeleteEdge: (id: string) => void;
}) {
  const [table, setTable] = useState<'nodes' | 'relations'>('nodes');
  const [term, setTerm] = useState('');
  const [sort, setSort] = useState<{ by: NodeColumn; down: boolean }>({
    by: 'created_at',
    down: false,
  });
  const [shown, setShown] = useState(PAGE);
  const needle = term.trim().toLowerCase();
  const links = useMemo(() => neighboursOf(graph.edges), [graph.edges]);

  const nodeRows = useMemo(() => {
    const valueOf = (node: InvNode) =>
      sort.by === 'links' ? (links.get(node.id)?.length ?? 0) : node[sort.by];
    const rows = nodes.filter((node) =>
      `${node.kind} ${node.value} ${node.note} ${node.origin}`.toLowerCase().includes(needle),
    );
    rows.sort((a, b) => {
      const x = valueOf(a);
      const y = valueOf(b);
      const order =
        typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y));
      return sort.down ? -order : order;
    });
    return rows;
  }, [nodes, needle, sort, links]);
  const edgeRows = useMemo(
    () =>
      edges.filter((edge) =>
        `${byId.get(edge.source)?.value} ${edge.relation} ${byId.get(edge.target)?.value}`
          .toLowerCase()
          .includes(needle),
      ),
    [edges, byId, needle],
  );
  const total = table === 'nodes' ? nodeRows.length : edgeRows.length;
  const allSelected = nodeRows.length > 0 && nodeRows.every((node) => selected.has(node.id));

  const header = (by: NodeColumn, label: string) => (
    <th
      className="px-3 py-2 font-medium"
      aria-sort={sort.by === by ? (sort.down ? 'descending' : 'ascending') : 'none'}
    >
      <button
        type="button"
        className="hover:text-content"
        onClick={() =>
          setSort((current) => ({ by, down: current.by === by ? !current.down : false }))
        }
      >
        {label} {sort.by === by ? (sort.down ? '↓' : '↑') : ''}
      </button>
    </th>
  );

  return (
    <div className="card overflow-hidden">
      <div className="flex flex-wrap items-center gap-2 border-b border-border-subtle p-2">
        <Segmented
          label={strings.graphTables.table}
          value={table}
          onChange={(next) => {
            setTable(next);
            setShown(PAGE);
          }}
          options={[
            {
              value: 'nodes',
              label: fill(strings.graphTables.nodesCount, { count: nodes.length }),
            },
            {
              value: 'relations',
              label: fill(strings.graphTables.relationsCount, { count: edges.length }),
            },
          ]}
        />
        <Input
          className="w-56"
          placeholder={strings.graphTables.filterTheRows}
          aria-label={strings.graphTables.filterTheRows}
          value={term}
          onChange={(event) => setTerm(event.target.value)}
        />
        <Button
          size="sm"
          className="ml-auto"
          icon={<Download className="h-4 w-4" aria-hidden />}
          onClick={() => (table === 'nodes' ? exportNodesCsv(graph) : exportEdgesCsv(graph))}
        >
          {strings.graphTables.csv}
        </Button>
      </div>
      <div className="max-h-[62vh] overflow-auto">
        <table className="w-full text-left text-sm">
          <thead className="sticky top-0 z-10 bg-surface-raised text-xs text-muted">
            {table === 'nodes' ? (
              <tr>
                <th className="w-8 px-3 py-2">
                  <input
                    type="checkbox"
                    aria-label={strings.graphTables.selectEveryRow}
                    checked={allSelected}
                    onChange={() => onSelect(allSelected ? [] : nodeRows.map((node) => node.id))}
                  />
                </th>
                {header('kind', strings.common.kind)}
                {header('value', strings.common.value)}
                {header('links', strings.common.relations)}
                {header('origin', strings.graphTables.origin)}
                {header('created_at', strings.graphTables.added)}
              </tr>
            ) : (
              <tr>
                <th className="px-3 py-2 font-medium">{strings.common.from}</th>
                <th className="px-3 py-2 font-medium">{strings.common.relation}</th>
                <th className="px-3 py-2 font-medium">{strings.common.to}</th>
                <th className="px-3 py-2 font-medium">{strings.graphTables.origin}</th>
                <th className="px-3 py-2" />
              </tr>
            )}
          </thead>
          <tbody className="divide-y divide-border-subtle">
            {table === 'nodes'
              ? nodeRows.slice(0, shown).map((node) => (
                  <tr
                    key={node.id}
                    className={cn(
                      'hover:bg-surface-hover',
                      selected.has(node.id) && 'bg-primary-soft',
                    )}
                  >
                    <td className="px-3 py-1.5">
                      <input
                        type="checkbox"
                        aria-label={fill(strings.graphTables.selectValue, { value: node.value })}
                        checked={selected.has(node.id)}
                        onChange={() => {
                          const next = new Set(selected);
                          if (!next.delete(node.id)) next.add(node.id);
                          onSelect([...next]);
                        }}
                      />
                    </td>
                    <td className="whitespace-nowrap px-3 py-1.5 text-xs">
                      <span
                        className="mr-1.5 inline-block h-2 w-2 rounded-pill"
                        style={{ background: flagColour(node.flag) ?? colourOf(node.kind) }}
                      />
                      {node.kind}
                    </td>
                    <td className="px-3 py-1.5">
                      <button
                        type="button"
                        className="text-left hover:text-primary [overflow-wrap:anywhere]"
                        onClick={() => onOpen(node.id)}
                      >
                        {node.value}
                      </button>
                      {node.note ? (
                        <p className="line-clamp-1 text-xs text-muted">{node.note}</p>
                      ) : null}
                    </td>
                    <td className="px-3 py-1.5 tabular-nums">{links.get(node.id)?.length ?? 0}</td>
                    <td className="px-3 py-1.5 text-xs text-muted">{originOf(node.origin)}</td>
                    <td className="whitespace-nowrap px-3 py-1.5 text-xs text-muted">
                      {formatRelative(node.created_at)}
                    </td>
                  </tr>
                ))
              : edgeRows.slice(0, shown).map((edge) => (
                  <tr key={edge.id} className="hover:bg-surface-hover">
                    <td className="px-3 py-1.5 [overflow-wrap:anywhere]">
                      {byId.get(edge.source)?.value}
                    </td>
                    <td className="px-3 py-1.5">
                      <button
                        type="button"
                        className="text-primary hover:underline"
                        onClick={() => onOpenEdge(edge.id)}
                      >
                        {edge.relation}
                      </button>
                    </td>
                    <td className="px-3 py-1.5 [overflow-wrap:anywhere]">
                      {byId.get(edge.target)?.value}
                    </td>
                    <td className="px-3 py-1.5 text-xs text-muted">{originOf(edge.origin)}</td>
                    <td className="whitespace-nowrap px-3 py-1.5 text-right">
                      {canWrite ? (
                        <>
                          <Button
                            size="sm"
                            variant="ghost"
                            aria-label={strings.graphTables.reverseTheRelation}
                            icon={<ArrowLeftRight className="h-4 w-4" aria-hidden />}
                            onClick={() => onReverse(edge)}
                          />
                          <Button
                            size="sm"
                            variant="ghost"
                            aria-label={strings.graphTables.deleteTheRelation}
                            icon={<Trash2 className="h-4 w-4" aria-hidden />}
                            onClick={() => onDeleteEdge(edge.id)}
                          />
                        </>
                      ) : null}
                    </td>
                  </tr>
                ))}
          </tbody>
        </table>
        {total === 0 ? (
          <p className="p-4 text-sm text-muted">{strings.graphTables.noRowMatches}</p>
        ) : null}
        {total > shown ? (
          <div className="p-3 text-center">
            <Button size="sm" onClick={() => setShown((count) => count + PAGE)}>
              {fill(strings.graphTables.showMoreTotalLeft, { total: total - shown })}
            </Button>
          </div>
        ) : null}
      </div>
    </div>
  );
}
