/** The side panels: one node, one relation, a selection, the runs, the assistant, sharing. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy, GitMerge, Link2, Pencil, Route as RouteIcon, Square, Trash2, X } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';

import { Badge, Button, Card, Field, Input, Select, Textarea } from '@/components/ui';
import { Markdown, safeHref } from '@/components/ui/Markdown';
import { useToast } from '@/components/ui/Toast';
import { formatRelative } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import {
  investigationsApi,
  messageOf,
  type InvEdge,
  type InvGraph,
  type InvNode,
  type InvScan,
  type NodePatch,
} from './api';
import { customKind, INTERACTION_TONE, KINDS, originOf, RELATIONS, useCustomKinds } from './kinds';
import { FlagRow } from './NodeMenu';

type ById = Map<string, InvNode>;

export function Suggestions() {
  const custom = useCustomKinds();
  const kinds = [...new Set([...KINDS, ...(custom.data ?? []).map((kind) => kind.name)])];
  return (
    <>
      <datalist id="inv-kinds">
        {kinds.map((kind) => (
          <option key={kind} value={kind} />
        ))}
      </datalist>
      <datalist id="inv-relations">
        {RELATIONS.map((relation) => (
          <option key={relation} value={relation} />
        ))}
      </datalist>
    </>
  );
}

function IconButton({
  label,
  onClick,
  children,
}: {
  label: string;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <Button
      size="sm"
      variant="ghost"
      className="w-8 px-0"
      title={label}
      aria-label={label}
      onClick={onClick}
    >
      {children}
    </Button>
  );
}

/** A fact found by a scan; a web address in it opens in a new tab. */
function Fact({ value }: { value: unknown }) {
  if (Array.isArray(value)) return <>{value.map(String).join(', ')}</>;
  const text = String(value);
  const href = /^https?:\/\//i.test(text) ? safeHref(text) : null;
  return href ? (
    <a
      className="text-primary hover:underline"
      href={href}
      target="_blank"
      rel="noreferrer noopener"
    >
      {text}
    </a>
  ) : (
    <>{text}</>
  );
}

function isFact(value: unknown): boolean {
  if (Array.isArray(value))
    return value.length > 0 && value.every((item) => typeof item !== 'object');
  return ['string', 'number', 'boolean'].includes(typeof value) && value !== '';
}

export function NodePanel({
  node,
  graph,
  byId,
  canWrite,
  onSelect,
  onRelate,
  onPath,
  onCopy,
  onDelete,
  onPatch,
  saving,
}: {
  node: InvNode;
  graph: InvGraph;
  byId: ById;
  canWrite: boolean;
  onSelect: (id: string) => void;
  onRelate: () => void;
  onPath: () => void;
  onCopy: () => void;
  onDelete: () => void;
  onPatch: (body: NodePatch, done?: () => void) => void;
  saving: boolean;
}) {
  const [editing, setEditing] = useState(false);
  const links = graph.edges.filter((edge) => edge.source === node.id || edge.target === node.id);
  const findings = (node.data.findings ?? {}) as Record<string, Record<string, unknown>>;
  const facts = Object.entries(node.data).filter(
    ([key, value]) => key !== 'findings' && isFact(value),
  );
  const props = Object.entries(node.props);
  return (
    <Card
      title={<span className="[overflow-wrap:anywhere]">{node.value}</span>}
      description={`${node.kind} · ${originOf(node.origin)}`}
    >
      <div className="-mt-1 mb-2 flex flex-wrap items-center gap-0.5">
        <IconButton label={strings.panels.copyTheValue} onClick={onCopy}>
          <Copy className="h-4 w-4" aria-hidden />
        </IconButton>
        {canWrite ? (
          <>
            <IconButton label={strings.common.edit} onClick={() => setEditing((open) => !open)}>
              <Pencil className="h-4 w-4" aria-hidden />
            </IconButton>
            <IconButton label={strings.panels.relateToAnotherNode} onClick={onRelate}>
              <Link2 className="h-4 w-4" aria-hidden />
            </IconButton>
          </>
        ) : null}
        <IconButton label={strings.panels.shortestPathToAnotherNode} onClick={onPath}>
          <RouteIcon className="h-4 w-4" aria-hidden />
        </IconButton>
        {canWrite ? (
          <IconButton label={strings.panels.deleteTheNode} onClick={onDelete}>
            <Trash2 className="h-4 w-4" aria-hidden />
          </IconButton>
        ) : null}
      </div>
      {canWrite ? (
        <div className="-mx-2 mb-2">
          <FlagRow current={node.flag} onFlag={(flag) => onPatch({ flag })} />
        </div>
      ) : null}

      {editing ? (
        <NodeForm
          node={node}
          saving={saving}
          onCancel={() => setEditing(false)}
          onSave={(body) => onPatch(body, () => setEditing(false))}
        />
      ) : (
        <>
          {node.note ? <Markdown source={node.note} className="mb-3 text-xs" /> : null}
          {props.length + facts.length > 0 ? (
            <dl className="mb-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
              {[...props, ...facts].map(([key, value], index) => (
                <div key={`${index}-${key}`} className="contents">
                  <dt className="text-muted">{key.replace(/_/g, ' ')}</dt>
                  <dd className="[overflow-wrap:anywhere]">
                    {String(value).length > 240 ? (
                      <details>
                        <summary className="cursor-pointer text-muted">
                          {String(value).slice(0, 120)}…
                        </summary>
                        <Fact value={value} />
                      </details>
                    ) : (
                      <Fact value={value} />
                    )}
                  </dd>
                </div>
              ))}
            </dl>
          ) : null}
          {Object.entries(findings).map(([scanner, entry]) => (
            <div key={scanner} className="mb-2 rounded-md border border-border-subtle p-2 text-xs">
              <p className="font-medium">{scanner}</p>
              <p className="mt-0.5 text-muted [overflow-wrap:anywhere]">
                {entry.verdict ? `${String(entry.verdict)} · ` : ''}
                {String(entry.headline ?? entry.status ?? '')}
              </p>
            </div>
          ))}
        </>
      )}

      <p className="mb-1 text-xs font-medium text-muted">
        {fill(strings.panels.relationsCount, { count: links.length })}
      </p>
      <ul className="max-h-56 space-y-1 overflow-y-auto text-xs">
        {links.map((edge) => {
          const outgoing = edge.source === node.id;
          const other = byId.get(outgoing ? edge.target : edge.source);
          return (
            <li key={edge.id}>
              <button
                type="button"
                className="w-full text-left hover:text-primary [overflow-wrap:anywhere]"
                onClick={() => other && onSelect(other.id)}
              >
                <span className="text-muted">
                  {outgoing ? '' : '← '}
                  {edge.relation}
                  {outgoing ? ' →' : ''}
                </span>{' '}
                {other?.value}
              </button>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

function NodeForm({
  node,
  saving,
  onCancel,
  onSave,
}: {
  node: InvNode;
  saving: boolean;
  onCancel: () => void;
  onSave: (body: NodePatch) => void;
}) {
  const [value, setValue] = useState(node.value);
  const [kind, setKind] = useState(node.kind);
  const [note, setNote] = useState(node.note);
  const [rows, setRows] = useState<[string, string][]>(() => {
    // The fields a custom kind declares are offered, empty, beside the ones already filled.
    const missing = (customKind(node.kind)?.fields ?? []).filter((field) => !(field in node.props));
    return [
      ...Object.entries(node.props),
      ...missing.map((field): [string, string] => [field, '']),
    ];
  });
  const setRow = (index: number, row: [string, string]) =>
    setRows((current) => current.map((item, at) => (at === index ? row : item)));
  return (
    <form
      className="mb-3"
      onSubmit={(event) => {
        event.preventDefault();
        // Only what changed is sent: an untouched value is not checked again.
        const body: NodePatch = {
          note,
          props: Object.fromEntries(
            rows
              .filter(([key, text]) => key.trim() && (text.trim() || key in node.props))
              .map(([k, v]) => [k.trim(), v]),
          ),
        };
        if (value.trim() !== node.value) body.value = value.trim();
        if (kind.trim() !== node.kind) body.kind = kind.trim();
        onSave(body);
      }}
    >
      <Field label={strings.common.value} htmlFor="edit-value" className="mb-2">
        <Input
          id="edit-value"
          value={value}
          maxLength={512}
          required
          onChange={(e) => setValue(e.target.value)}
        />
      </Field>
      <Field label={strings.common.kind} htmlFor="edit-kind" className="mb-2">
        <Input
          id="edit-kind"
          list="inv-kinds"
          value={kind}
          maxLength={32}
          required
          onChange={(e) => setKind(e.target.value)}
        />
      </Field>
      <Field label={strings.panels.noteMarkdown} htmlFor="edit-note" className="mb-2">
        <Textarea
          id="edit-note"
          rows={4}
          value={note}
          maxLength={8000}
          onChange={(e) => setNote(e.target.value)}
        />
      </Field>
      <p className="field-label">{strings.panels.properties}</p>
      {rows.map(([key, text], index) => (
        <div key={index} className="mb-1.5 flex gap-1.5">
          <Input
            className="h-8 w-2/5 text-xs"
            aria-label={strings.panels.propertyName}
            placeholder={strings.panels.name}
            value={key}
            onChange={(event) => setRow(index, [event.target.value, text])}
          />
          <Input
            className="h-8 text-xs"
            aria-label={strings.panels.propertyValue}
            placeholder={strings.panels.value}
            value={text}
            onChange={(event) => setRow(index, [key, event.target.value])}
          />
          <IconButton
            label={strings.panels.removeTheProperty}
            onClick={() => setRows((current) => current.filter((_, at) => at !== index))}
          >
            <X className="h-4 w-4" aria-hidden />
          </IconButton>
        </div>
      ))}
      <Button
        type="button"
        size="sm"
        variant="ghost"
        onClick={() => setRows((c) => [...c, ['', '']])}
      >
        {strings.panels.addAProperty}
      </Button>
      <div className="mt-2 flex gap-2">
        <Button type="submit" size="sm" variant="primary" loading={saving}>
          {strings.common.save}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          {strings.common.cancel}
        </Button>
      </div>
    </form>
  );
}

export function EdgePanel({
  edge,
  byId,
  canWrite,
  onSelect,
  onSave,
  onDelete,
}: {
  edge: InvEdge;
  byId: ById;
  canWrite: boolean;
  onSelect: (id: string) => void;
  onSave: (relation: string, reverse: boolean) => void;
  onDelete: () => void;
}) {
  const [relation, setRelation] = useState(edge.relation);
  const end = (id: string) => (
    <button
      type="button"
      className="text-left text-primary hover:underline [overflow-wrap:anywhere]"
      onClick={() => onSelect(id)}
    >
      {byId.get(id)?.value ?? id}
    </button>
  );
  return (
    <Card title={edge.relation} description={strings.common.relation}>
      <p className="text-sm">
        {end(edge.source)} → {end(edge.target)}
      </p>
      <p className="mt-2 text-xs text-muted">
        {originOf(edge.origin)}
        {edge.job_id ? (
          <>
            {' · '}
            <Link className="text-primary hover:underline" to={`/jobs/${edge.job_id}`}>
              {strings.panels.scanJob}
            </Link>
          </>
        ) : null}
      </p>
      {canWrite ? (
        <form
          className="mt-3"
          onSubmit={(event) => {
            event.preventDefault();
            onSave(relation, false);
          }}
        >
          <Input
            list="inv-relations"
            aria-label={strings.common.relation}
            value={relation}
            maxLength={64}
            required
            onChange={(event) => setRelation(event.target.value)}
          />
          <div className="mt-2 flex flex-wrap gap-2">
            <Button
              type="submit"
              size="sm"
              variant="primary"
              disabled={relation.trim() === edge.relation}
            >
              {strings.panels.rename}
            </Button>
            <Button type="button" size="sm" onClick={() => onSave(edge.relation, true)}>
              {strings.panels.reverse}
            </Button>
            <Button type="button" size="sm" variant="danger" onClick={onDelete}>
              {strings.common.delete}
            </Button>
          </div>
        </form>
      ) : null}
    </Card>
  );
}

export function SelectionPanel({
  nodes,
  canWrite,
  onSelect,
  onFlag,
  onMerge,
  onCopy,
  onRelate,
  onDelete,
}: {
  nodes: InvNode[];
  canWrite: boolean;
  onSelect: (id: string) => void;
  onFlag: (flag: string | null) => void;
  onMerge: (keepId: string) => void;
  onCopy: () => void;
  onRelate: () => void;
  onDelete: () => void;
}) {
  const [keep, setKeep] = useState(nodes[0]?.id ?? '');
  const kept = nodes.some((node) => node.id === keep) ? keep : (nodes[0]?.id ?? '');
  return (
    <Card
      title={fill(strings.panels.countNodesSelected, { count: nodes.length })}
      description={strings.panels.rightClickOneOfThemToScanThem}
    >
      <ul className="mb-3 max-h-48 space-y-0.5 overflow-y-auto text-xs">
        {nodes.map((node) => (
          <li key={node.id}>
            <button
              type="button"
              className="w-full text-left hover:text-primary [overflow-wrap:anywhere]"
              onClick={() => onSelect(node.id)}
            >
              <span className="text-muted">{node.kind}</span> {node.value}
            </button>
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-1.5">
        <Button size="sm" icon={<Copy className="h-4 w-4" aria-hidden />} onClick={onCopy}>
          {strings.common.copy}
        </Button>
        {canWrite ? (
          <>
            <Button size="sm" icon={<Link2 className="h-4 w-4" aria-hidden />} onClick={onRelate}>
              {strings.panels.relateTo}
            </Button>
            <Button
              size="sm"
              variant="danger"
              icon={<Trash2 className="h-4 w-4" aria-hidden />}
              onClick={onDelete}
            >
              {strings.common.delete}
            </Button>
          </>
        ) : null}
      </div>
      {canWrite ? (
        <>
          <div className="-mx-2 mt-2">
            <FlagRow current={null} onFlag={onFlag} />
          </div>
          <Field
            label={strings.panels.mergeInto}
            htmlFor="merge-keep"
            className="mb-0 mt-2"
            hint={strings.panels.theOthersBecomeAliasesOfThisNode}
          >
            <div className="flex gap-2">
              <Select
                id="merge-keep"
                value={kept}
                onChange={(event) => setKeep(event.target.value)}
              >
                {nodes.map((node) => (
                  <option key={node.id} value={node.id}>
                    {node.value}
                  </option>
                ))}
              </Select>
              <Button
                icon={<GitMerge className="h-4 w-4" aria-hidden />}
                onClick={() => onMerge(kept)}
              >
                {strings.panels.merge}
              </Button>
            </div>
          </Field>
        </>
      ) : null}
    </Card>
  );
}

const RUN_TONE = {
  RUNNING: 'info',
  DONE: 'success',
  STOPPED: 'warning',
  FAILED: 'danger',
} as const;

export function RunsPanel({
  graph,
  byId,
  canWrite,
  onSelect,
  onStop,
}: {
  graph: InvGraph;
  byId: ById;
  canWrite: boolean;
  onSelect: (id: string) => void;
  onStop: (runId: string) => void;
}) {
  return (
    <div className="space-y-3">
      {graph.flow_runs.length > 0 ? (
        <Card title={strings.common.flows}>
          <ul className="max-h-56 divide-y divide-border-subtle overflow-y-auto text-xs">
            {graph.flow_runs.map((run) => (
              <li key={run.id} className="flex items-center justify-between gap-2 py-2">
                <div className="min-w-0">
                  <p className="truncate font-medium" title={run.name}>
                    {run.name}
                  </p>
                  <p className="text-faint">
                    {fill(strings.panels.scanslaunchedScansScansrefused, {
                      scanslaunched: run.scans_launched,
                      scansrefused: run.scans_refused
                        ? fill(strings.panels.scansrefusedRefused, {
                            scansrefused: run.scans_refused,
                          })
                        : '',
                      createdat: formatRelative(run.created_at),
                    })}
                  </p>
                  {run.message ? <p className="text-muted">{run.message}</p> : null}
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Badge tone={RUN_TONE[run.status]}>{run.status}</Badge>
                  {canWrite && run.status === 'RUNNING' ? (
                    <IconButton label={strings.panels.stopTheFlow} onClick={() => onStop(run.id)}>
                      <Square className="h-3.5 w-3.5" aria-hidden />
                    </IconButton>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        </Card>
      ) : null}
      <Card title={strings.common.scans}>
        {graph.scans.length === 0 ? (
          <p className="text-sm text-muted">{strings.common.noneYet}</p>
        ) : (
          <ul className="max-h-[52vh] divide-y divide-border-subtle overflow-y-auto text-xs">
            {graph.scans.map((scan) => (
              <ScanRow
                key={scan.id}
                scan={scan}
                node={scan.node_id ? byId.get(scan.node_id) : undefined}
                onSelect={onSelect}
              />
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

function ScanRow({
  scan,
  node,
  onSelect,
}: {
  scan: InvScan;
  node: InvNode | undefined;
  onSelect: (id: string) => void;
}) {
  const tone =
    scan.status === 'SUCCESS'
      ? 'success'
      : scan.status === 'PARTIAL_FAILURE'
        ? 'warning'
        : scan.finished
          ? 'danger'
          : 'info';
  const status = <Badge tone={tone}>{scan.status}</Badge>;
  return (
    <li className="py-2">
      <div className="flex items-center justify-between gap-2">
        <button
          type="button"
          className="min-w-0 truncate text-left hover:text-primary"
          title={node ? `${scan.scanner} ${node.value}` : scan.scanner}
          disabled={!node}
          onClick={() => node && onSelect(node.id)}
        >
          <span className="font-medium">{scan.scanner}</span>{' '}
          <span className="text-muted">
            {fill(strings.panels.onValue, { value: node?.value ?? strings.panels.aDeletedNode })}
          </span>
        </button>
        {scan.job_id ? <Link to={`/jobs/${scan.job_id}`}>{status}</Link> : status}
      </div>
      <p className="mt-0.5 flex items-center gap-1.5 text-faint">
        <Badge tone={INTERACTION_TONE[scan.interaction]}>{scan.interaction}</Badge>
        {scan.finished
          ? fill(strings.panels.nodesaddedNodesEdgesaddedRelations, {
              nodesadded: scan.nodes_added,
              edgesadded: scan.edges_added,
            })
          : strings.panels.running}{' '}
        · {formatRelative(scan.created_at)}
      </p>
      {scan.error ? (
        <p className="mt-0.5 text-danger [overflow-wrap:anywhere]">{scan.error}</p>
      ) : null}
    </li>
  );
}

export function AskPanel({
  investigationId,
  selected,
  canWrite,
}: {
  investigationId: string;
  selected: string[];
  canWrite: boolean;
}) {
  const [question, setQuestion] = useState('');
  const [turns, setTurns] = useState<{ question: string; answer: string }[]>([]);
  const ask = useMutation({
    mutationFn: (text: string) =>
      investigationsApi.ask(investigationId, text, selected.slice(0, 500)),
    onSuccess: ({ answer }, text) => {
      setTurns((current) => [...current, { question: text, answer }]);
      setQuestion('');
    },
  });
  return (
    <Card
      title={strings.panels.askAboutThisGraph}
      description={
        selected.length > 0
          ? fill(
              selected.length > 1
                ? strings.panels.aboutTheCountSelectedNodes
                : strings.panels.aboutTheCountSelectedNode,
              { count: selected.length },
            )
          : strings.panels.aboutTheWholeGraphSelectNodesTo
      }
    >
      <div className="mb-3 max-h-[42vh] space-y-3 overflow-y-auto">
        {turns.map((turn, index) => (
          <div key={index} className="text-sm">
            <p className="font-medium [overflow-wrap:anywhere]">{turn.question}</p>
            <Markdown source={turn.answer} className="mt-1" />
          </div>
        ))}
      </div>
      {ask.error ? (
        <p className="mb-2 text-xs text-danger" role="alert">
          {messageOf(ask.error)}
        </p>
      ) : null}
      {canWrite ? (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            ask.mutate(question.trim());
          }}
        >
          <Textarea
            rows={3}
            aria-label={strings.panels.question}
            placeholder={strings.panels.whichAssetsShareTheSameHost}
            value={question}
            maxLength={2000}
            required
            onChange={(event) => setQuestion(event.target.value)}
          />
          <p className="my-2 text-xs text-faint">
            {strings.panels.theGraphIsSentToTheModelConfigured}
          </p>
          <Button
            type="submit"
            size="sm"
            variant="primary"
            loading={ask.isPending}
            disabled={!question.trim()}
          >
            {strings.panels.ask}
          </Button>
        </form>
      ) : (
        <p className="text-sm text-muted">{strings.panels.readOnly}</p>
      )}
    </Card>
  );
}

export function SharePanel({
  investigationId,
  canWrite,
}: {
  investigationId: string;
  canWrite: boolean;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [username, setUsername] = useState('');
  const key = ['investigations', 'members', investigationId];
  const members = useQuery({
    queryKey: key,
    queryFn: () => investigationsApi.members(investigationId),
  });
  const change = useMutation({
    mutationFn: (input: { add: string } | { remove: string }) =>
      'add' in input
        ? investigationsApi.share(investigationId, input.add)
        : investigationsApi.unshare(investigationId, input.remove),
    onSuccess: (list) => {
      queryClient.setQueryData(key, list);
      setUsername('');
    },
    onError: (error) => toast.error(strings.panels.theSharingWasRefused, messageOf(error)),
  });
  return (
    <Card
      title={strings.panels.sharedWith}
      description={strings.panels.theseAccountsOpenTheWholeCase}
    >
      {members.error ? <p className="text-xs text-danger">{messageOf(members.error)}</p> : null}
      {members.data?.length === 0 ? (
        <p className="text-sm text-muted">{strings.panels.nobodyYet}</p>
      ) : null}
      <ul className="mb-3 divide-y divide-border-subtle text-sm">
        {members.data?.map((member) => (
          <li key={member.id} className="flex items-center justify-between py-1.5">
            {member.username}
            {canWrite ? (
              <IconButton
                label={fill(strings.panels.stopSharingWithUsername, { username: member.username })}
                onClick={() => change.mutate({ remove: member.id })}
              >
                <X className="h-4 w-4" aria-hidden />
              </IconButton>
            ) : null}
          </li>
        ))}
      </ul>
      {canWrite ? (
        <form
          className="flex gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            change.mutate({ add: username.trim() });
          }}
        >
          <Input
            aria-label={strings.panels.userName}
            placeholder={strings.panels.userName}
            value={username}
            maxLength={128}
            required
            onChange={(event) => setUsername(event.target.value)}
          />
          <Button type="submit" loading={change.isPending}>
            {strings.common.share}
          </Button>
        </form>
      ) : null}
    </Card>
  );
}
