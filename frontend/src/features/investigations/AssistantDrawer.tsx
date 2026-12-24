/**
 * The case assistant: a conversation beside the graph, whatever the view.
 *
 * It stays mounted while closed, so the conversation and a question in flight
 * survive closing it. Nothing is stored: leaving the graph forgets it, unless an
 * answer was saved as an analysis.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Eraser, NotebookPen, SendHorizontal, Sparkles, X } from 'lucide-react';
import { useEffect, useRef, useState, type KeyboardEvent } from 'react';

import { Badge, Button, Textarea } from '@/components/ui';
import { Markdown } from '@/components/ui/Markdown';
import { useToast } from '@/components/ui/Toast';
import { assistantApi } from '@/features/assistant/api';
import { fill, strings } from '@/lib/i18n';
import { investigationsApi, messageOf, type InvNode, type Turn } from './api';
import { colourOf, iconOf } from './kinds';
import { mentionedNodes } from './mentions';

const SUGGESTIONS = [
  strings.assistantDrawer.suggestSummary,
  strings.assistantDrawer.suggestShared,
  strings.assistantDrawer.suggestNext,
  strings.assistantDrawer.suggestOdd,
];
/** What the server accepts. */
const MAX_HISTORY = 6;
const MAX_ANSWER = 8000;
const MAX_NODES = 500;
const MAX_TITLE = 160;

export function AssistantDrawer({
  open,
  investigationId,
  nodes,
  selected,
  canWrite,
  onClose,
  onSelect,
}: {
  open: boolean;
  investigationId: string;
  nodes: InvNode[];
  selected: string[];
  canWrite: boolean;
  onClose: () => void;
  onSelect: (ids: string[]) => void;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [question, setQuestion] = useState('');
  const [turns, setTurns] = useState<Turn[]>([]);
  const [saved, setSaved] = useState<ReadonlySet<Turn>>(new Set());
  const input = useRef<HTMLTextAreaElement | null>(null);
  const end = useRef<HTMLDivElement | null>(null);

  const status = useQuery({
    queryKey: ['assistant'],
    queryFn: assistantApi.status,
    enabled: open,
  });
  const ask = useMutation({
    mutationFn: (asked: string) =>
      investigationsApi.ask(
        investigationId,
        asked,
        selected.slice(0, MAX_NODES),
        turns
          .slice(-MAX_HISTORY)
          .map((turn) => ({ ...turn, answer: turn.answer.slice(0, MAX_ANSWER) })),
      ),
    onSuccess: ({ answer }, asked) =>
      setTurns((current) => [...current, { question: asked, answer }]),
    // The question comes back to the field, ready to be sent again.
    onError: (_, asked) => setQuestion((current) => current || asked),
  });
  const save = useMutation({
    mutationFn: (turn: Turn) =>
      investigationsApi.saveNote(investigationId, null, {
        title: turn.question.slice(0, MAX_TITLE),
        body: turn.answer,
      }),
    onSuccess: (_, turn) => {
      setSaved((current) => new Set(current).add(turn));
      void queryClient.invalidateQueries({ queryKey: ['investigations', 'notes'] });
      toast.success(strings.assistantDrawer.saved);
    },
    onError: (error) => toast.error(strings.assistantDrawer.theAnswerWasNotSaved, messageOf(error)),
  });

  useEffect(() => {
    if (open) input.current?.focus();
  }, [open]);
  useEffect(() => {
    if (open) end.current?.scrollIntoView({ block: 'end' });
  }, [open, turns.length, ask.isPending, ask.error]);

  if (!open) return null;

  const unavailable = status.data && !status.data.available;
  const ready = canWrite && !unavailable;

  function send(asked: string) {
    const trimmed = asked.trim();
    if (!trimmed || ask.isPending || !ready) return;
    setQuestion('');
    ask.mutate(trimmed);
  }

  function onKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key !== 'Enter' || event.shiftKey || event.nativeEvent.isComposing) return;
    event.preventDefault();
    send(question);
  }

  return (
    <aside
      aria-label={strings.assistantDrawer.caseAssistant}
      className="fixed bottom-0 right-0 top-[var(--topbar-height)] z-20 flex w-full flex-col border-l border-border bg-surface-raised shadow-lg sm:w-[26rem]"
      onKeyDown={(event) => {
        if (event.key !== 'Escape') return;
        // The page would also clear the selection the question is about.
        event.stopPropagation();
        onClose();
      }}
    >
      <header className="flex items-center gap-3 border-b border-border-subtle px-4 py-3">
        <span className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-primary-soft text-primary">
          <Sparkles className="h-4 w-4" aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <h2 className="text-sm font-semibold">{strings.assistantDrawer.caseAssistant}</h2>
          <p className="truncate text-xs text-muted" title={status.data?.model}>
            {status.data?.available && status.data.model
              ? status.data.model
              : strings.assistantDrawer.answersFromThisGraph}
          </p>
        </div>
        {turns.length > 0 ? (
          <Button
            size="sm"
            variant="ghost"
            title={strings.assistantDrawer.clear}
            aria-label={strings.assistantDrawer.clear}
            icon={<Eraser className="h-4 w-4" aria-hidden />}
            disabled={ask.isPending}
            onClick={() => {
              setTurns([]);
              ask.reset();
            }}
          />
        ) : null}
        <Button
          size="sm"
          variant="ghost"
          title={strings.common.close}
          aria-label={strings.common.close}
          icon={<X className="h-4 w-4" aria-hidden />}
          onClick={onClose}
        />
      </header>

      <div className="flex-1 space-y-5 overflow-y-auto px-4 py-4" aria-live="polite">
        {unavailable ? (
          <div className="rounded-lg border border-border bg-surface-sunken p-3 text-sm">
            <p className="font-medium">{strings.assistantDrawer.unavailable}</p>
            <p className="mt-1 text-muted">
              {status.data?.reason || strings.assistantDrawer.askAnAdministrator}
            </p>
          </div>
        ) : !canWrite ? (
          <p className="text-sm text-muted">{strings.assistantDrawer.readOnly}</p>
        ) : turns.length === 0 && !ask.isPending ? (
          <div>
            <p className="mb-3 text-sm font-medium">
              {strings.assistantDrawer.askAnythingAboutTheCase}
            </p>
            <ul className="space-y-2">
              {SUGGESTIONS.map((suggestion) => (
                <li key={suggestion}>
                  <button
                    type="button"
                    className="w-full rounded-lg border border-border px-3 py-2.5 text-left text-sm text-muted hover:border-border-strong hover:bg-surface-hover hover:text-content"
                    onClick={() => send(suggestion)}
                  >
                    {suggestion}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        {turns.map((turn, index) => {
          const mentioned = mentionedNodes(turn.answer, nodes);
          return (
            <article key={index} className="space-y-3">
              <Question asked={turn.question} />
              <div className="text-sm">
                <Markdown source={turn.answer} className="[overflow-wrap:anywhere]" />
                {mentioned.length > 0 ? (
                  <div className="mt-3">
                    <p className="mb-1.5 text-xs text-faint">{strings.assistantDrawer.mentioned}</p>
                    <ul className="flex flex-wrap gap-1.5">
                      {mentioned.map((node) => {
                        const Icon = iconOf(node.kind);
                        return (
                          <li key={node.id} className="max-w-full">
                            <button
                              type="button"
                              title={node.value}
                              className="flex min-h-6 max-w-full items-center gap-1.5 rounded-md border border-border px-2 py-1 text-xs hover:bg-surface-hover"
                              onClick={() => onSelect([node.id])}
                            >
                              <Icon
                                className="h-3 w-3 shrink-0"
                                style={{ color: colourOf(node.kind) }}
                                aria-hidden
                              />
                              <span className="truncate font-mono">{node.value}</span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                ) : null}
                <Button
                  size="sm"
                  variant="ghost"
                  className="-ml-2 mt-2"
                  icon={<NotebookPen className="h-4 w-4" aria-hidden />}
                  disabled={saved.has(turn) || save.isPending}
                  onClick={() => save.mutate(turn)}
                >
                  {saved.has(turn)
                    ? strings.assistantDrawer.saved
                    : strings.assistantDrawer.saveAsAnalysis}
                </Button>
              </div>
            </article>
          );
        })}

        {ask.isPending ? (
          <div className="space-y-3">
            <Question asked={ask.variables} />
            <p className="flex items-center gap-2 text-sm text-muted">
              <Sparkles className="h-4 w-4 animate-pulse text-primary" aria-hidden />
              {strings.assistantDrawer.thinking}
            </p>
          </div>
        ) : null}
        {ask.error ? (
          <p
            className="rounded-lg border border-danger-border bg-danger-soft px-3 py-2 text-sm text-danger [overflow-wrap:anywhere]"
            role="alert"
          >
            {messageOf(ask.error)}
          </p>
        ) : null}
        <div ref={end} />
      </div>

      {ready ? (
        <form
          className="border-t border-border-subtle px-4 py-3"
          onSubmit={(event) => {
            event.preventDefault();
            send(question);
          }}
        >
          <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-faint">
            <Badge tone={selected.length > 0 ? 'info' : 'neutral'}>
              {selected.length === 0
                ? strings.assistantDrawer.wholeGraph
                : fill(
                    selected.length > 1
                      ? strings.assistantDrawer.countSelectedNodes
                      : strings.assistantDrawer.countSelectedNode,
                    {
                      count: selected.length,
                    },
                  )}
            </Badge>
            {selected.length === 0 ? strings.assistantDrawer.scopeHint : null}
          </div>
          <div className="flex items-end gap-2">
            <Textarea
              ref={input}
              rows={2}
              className="flex-1 resize-none"
              aria-label={strings.assistantDrawer.question}
              placeholder={strings.assistantDrawer.placeholder}
              value={question}
              maxLength={2000}
              onChange={(event) => setQuestion(event.target.value)}
              onKeyDown={onKeyDown}
            />
            <Button
              type="submit"
              variant="primary"
              aria-label={strings.assistantDrawer.send}
              title={strings.assistantDrawer.send}
              icon={<SendHorizontal className="h-4 w-4" aria-hidden />}
              loading={ask.isPending}
              disabled={!question.trim()}
            />
          </div>
          <p className="mt-2 text-xs text-faint">{strings.assistantDrawer.keys}</p>
        </form>
      ) : null}
    </aside>
  );
}

function Question({ asked }: { asked: string }) {
  return (
    <p className="ml-8 whitespace-pre-wrap rounded-lg rounded-tr-sm bg-primary-soft px-3 py-2 text-sm [overflow-wrap:anywhere]">
      <span className="sr-only">{strings.assistantDrawer.you}: </span>
      {asked}
    </p>
  );
}
