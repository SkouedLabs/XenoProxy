/**
 * The assistant: conversations on the left, the exchange in the middle, and
 * what the conversation has looked at on the right.
 *
 * Two things here are security decisions rather than presentation ones.
 *
 * The answer is rendered by `RichText`, which builds React elements from a small
 * Markdown subset and never emits HTML, a link or an image. A model repeats what it was given, and what
 * it was given includes provider reports that an attacker controls; an
 * auto-loaded remote image in an answer is a way to send the conversation
 * somewhere else, one pixel at a time.
 *
 * The agent's steps are shown in full. An analyst has to be able to see which
 * tool ran with which arguments before trusting a conclusion drawn from it.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Bot,
  ChevronDown,
  Loader2,
  MessageSquare,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Search,
  Send,
  Trash2,
  User,
  Wrench,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Menu,
  MenuItem,
  Skeleton,
} from '@/components/ui';
import { XenoScoreChip } from '@/components/ui/XenoScoreBadge';
import { useToast } from '@/components/ui/Toast';
import { VerdictBadge } from '@/components/ui/verdict';
import { ApiError } from '@/lib/api-client';
import { formatRelative } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import type { AgentStep, ChatMessage, TouchedObservable, Verdict } from '@/lib/types';
import { assistantApi, streamAnswer } from './api';
import { RichText } from './RichText';

const VERDICTS = new Set(['clean', 'suspicious', 'malicious', 'unknown']);

// A job in any other state is still moving, so the panel keeps watching it.
const TERMINAL_STATUSES = new Set(['SUCCESS', 'PARTIAL_FAILURE', 'FAILED', 'KILLED']);

const RAIL_STATE_KEY = 'xenoproxy.assistant.rail';

/**
 * The conversation rail starts hidden.
 *
 * A chat is read far more often than it is switched, and the rail costs the
 * message column a quarter of its width to list something an analyst picks
 * once. Hidden by default, with the picker in the header for the times they do
 * switch, and the choice is remembered.
 */
function readRailOpen(): boolean {
  try {
    return window.localStorage.getItem(RAIL_STATE_KEY) === 'open';
  } catch {
    return false;
  }
}

interface LiveStep {
  index: number;
  tool: string;
  arguments: Record<string, unknown>;
  done: boolean;
  ok?: boolean;
  result?: unknown;
}

/** The exchange in progress: shown at once, before the server has stored anything. */
interface Turn {
  question: string;
  text: string;
  steps: LiveStep[];
}

function LiveSteps({ steps }: { steps: LiveStep[] }) {
  if (steps.length === 0) return null;
  return (
    <ol className="mb-2 space-y-1.5">
      {steps.map((step) => (
        <li
          key={step.index}
          className="rounded-md border border-border-subtle bg-surface-sunken px-2.5 py-1.5 text-xs"
        >
          <span className="flex flex-wrap items-center gap-2">
            {step.done ? (
              <Wrench className="h-3 w-3 text-muted" aria-hidden />
            ) : (
              <Loader2 className="h-3 w-3 animate-spin text-primary" aria-hidden />
            )}
            <code className="rounded bg-surface px-1.5 py-0.5 font-mono">{step.tool}</code>
            {step.done ? (
              step.ok ? (
                <Badge tone="success">{strings.assistantPage.ok}</Badge>
              ) : (
                <Badge tone="danger">{strings.assistantPage.refused}</Badge>
              )
            ) : (
              <span className="text-faint">{strings.assistantPage.running}</span>
            )}
          </span>
          {Object.keys(step.arguments).length > 0 ? (
            <code
              className="mt-1 block truncate font-mono text-[11px] text-muted"
              title={JSON.stringify(step.arguments)}
            >
              {JSON.stringify(step.arguments)}
            </code>
          ) : null}
        </li>
      ))}
    </ol>
  );
}

function StepTrace({ steps }: { steps: AgentStep[] }) {
  if (steps.length === 0) return null;
  return (
    <details className="mt-2.5 rounded-lg border border-border-subtle bg-surface-sunken px-2.5 py-1.5">
      <summary className="cursor-pointer text-xs text-muted marker:text-faint">
        <Wrench className="mr-1 inline h-3 w-3" aria-hidden />
        {fill(
          steps.length === 1
            ? strings.assistantPage.countToolCall
            : strings.assistantPage.countToolCalls,
          { count: steps.length },
        )}
      </summary>
      <ol className="mt-2 space-y-2">
        {steps.map((step, index) => (
          <li key={`${step.tool}-${index}`} className="text-xs">
            <span className="flex flex-wrap items-center gap-2">
              <code className="rounded bg-surface px-1.5 py-0.5 font-mono">{step.tool}</code>
              {step.ok ? (
                <Badge tone="success">{strings.assistantPage.ok}</Badge>
              ) : (
                <Badge tone="danger">{strings.assistantPage.refused}</Badge>
              )}
            </span>
            <pre className="mt-1 max-h-56 overflow-auto rounded-md bg-surface p-2 font-mono text-[11px] leading-relaxed">
              {JSON.stringify({ arguments: step.arguments, result: step.result }, null, 2)}
            </pre>
          </li>
        ))}
      </ol>
    </details>
  );
}

/** An avatar beside the bubble, so a long thread stays readable by shape. */
function Speaker({ mine }: { mine: boolean }) {
  return (
    <span
      className={`grid h-7 w-7 shrink-0 place-items-center rounded-pill ${
        mine
          ? 'bg-surface-raised text-muted'
          : 'bg-gradient-to-br from-accent-from to-accent-to text-primary-content'
      }`}
      aria-hidden
    >
      {mine ? <User className="h-3.5 w-3.5" /> : <Bot className="h-3.5 w-3.5" />}
    </span>
  );
}

function Bubble({ message }: { message: ChatMessage }) {
  const mine = message.role === 'user';
  return (
    <li className={`flex items-start gap-2.5 ${mine ? 'flex-row-reverse' : ''}`}>
      <Speaker mine={mine} />
      <div className={`min-w-0 max-w-[82%] ${mine ? 'text-right' : ''}`}>
        <p className="mb-1 text-[11px] text-faint">
          {mine ? strings.assistantPage.you : strings.common.assistant} ·{' '}
          {formatRelative(message.created_at)}
        </p>
        <div
          className={`inline-block rounded-lg border px-3.5 py-2.5 text-left ${
            mine
              ? 'border-primary-border bg-primary-soft'
              : 'border-border bg-surface-raised shadow-sm'
          }`}
        >
          {mine ? (
            <p className="whitespace-pre-wrap break-words text-sm leading-relaxed">
              {message.content}
            </p>
          ) : (
            <RichText text={message.content} />
          )}
          <StepTrace steps={message.steps ?? []} />
        </div>
      </div>
    </li>
  );
}

/**
 * What the conversation has looked at.
 *
 * Twenty exchanges in, nobody remembers which addresses were checked or which
 * came back bad. The list is derived from the tool results the trace already
 * shows, so it can never claim something the conversation did not actually do.
 */
function TouchedPanel({ observables }: { observables: TouchedObservable[] }) {
  if (observables.length === 0) {
    return (
      <p className="px-1 text-xs text-faint">
        {strings.assistantPage.nothingYetAskAboutAnObservableAndIt}
      </p>
    );
  }
  return (
    <ul className="space-y-1.5">
      {observables.map((entry) => {
        const body = (
          <>
            <span
              className="block truncate font-mono text-xs group-hover:text-primary"
              title={entry.value}
            >
              {entry.value}
            </span>
            <span className="mt-1 flex flex-wrap items-center gap-1.5">
              {entry.type ? <Badge tone="info">{entry.type}</Badge> : null}
              {/* A scan the chat submitted is still running for a while after
                  the answer was written, so the state is shown rather than a
                  verdict that does not exist yet. */}
              {entry.status && !TERMINAL_STATUSES.has(entry.status) ? (
                <Badge tone="primary">
                  <Loader2 className="h-3 w-3 animate-spin" aria-hidden />
                  {entry.status === 'PENDING'
                    ? strings.assistantPage.queued
                    : strings.common.running}
                </Badge>
              ) : entry.verdict && VERDICTS.has(entry.verdict) ? (
                <VerdictBadge verdict={entry.verdict as Verdict} />
              ) : null}
              {entry.score !== undefined && VERDICTS.has(entry.band ?? '') ? (
                <XenoScoreChip
                  score={{ score: Number(entry.score), band: entry.band as Verdict, scale: 100 }}
                />
              ) : null}
            </span>
          </>
        );
        return (
          <li key={entry.value}>
            {entry.job_id ? (
              <Link
                to={`/jobs/${entry.job_id}`}
                className="group block rounded-lg border border-border bg-surface-raised px-2.5 py-2 transition-colors duration-fast ease-out hover:border-border-strong"
              >
                {body}
              </Link>
            ) : (
              <div className="rounded-lg border border-border-subtle px-2.5 py-2">{body}</div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

export function AssistantPage() {
  const [params, setParams] = useSearchParams();
  const queryClient = useQueryClient();
  const toast = useToast();
  const [draft, setDraft] = useState('');
  const [turn, setTurn] = useState<Turn | null>(null);
  const [railOpen, setRailOpen] = useState(readRailOpen);
  const bottom = useRef<HTMLDivElement>(null);

  const conversationId = params.get('c') ?? '';
  const jobId = params.get('job') ?? '';

  const statusQuery = useQuery({ queryKey: ['assistant'], queryFn: assistantApi.status });
  const listQuery = useQuery({
    queryKey: ['assistant', 'conversations'],
    queryFn: assistantApi.conversations,
    enabled: Boolean(statusQuery.data?.available),
  });
  const threadQuery = useQuery({
    queryKey: ['assistant', 'conversation', conversationId],
    queryFn: () => assistantApi.read(conversationId),
    enabled: Boolean(conversationId),
    // A scan the assistant submitted finishes in the worker, minutes after the
    // answer was written. Without this the panel keeps showing the state the
    // tool saw, which is "pending" forever. Polling stops on its own once
    // every referenced job has reached a terminal state.
    refetchInterval: (query) =>
      (query.state.data?.observables ?? []).some(
        (entry) => entry.status && !TERMINAL_STATUSES.has(entry.status),
      )
        ? 4000
        : false,
  });

  function select(id: string) {
    const next = new URLSearchParams(params);
    next.set('c', id);
    next.delete('job');
    setParams(next, { replace: true });
  }

  const openMutation = useMutation({
    mutationFn: () => assistantApi.open(jobId || undefined),
    onSuccess: (conversation) => {
      void queryClient.invalidateQueries({ queryKey: ['assistant', 'conversations'] });
      select(conversation.id);
    },
    onError: (error) =>
      toast.error(
        strings.assistantPage.theConversationCouldNotBeOpened,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      ),
  });

  const removeMutation = useMutation({
    mutationFn: (id: string) => assistantApi.remove(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['assistant', 'conversations'] });
      const next = new URLSearchParams(params);
      next.delete('c');
      setParams(next, { replace: true });
    },
  });

  const askMutation = useMutation({
    mutationFn: async (message: string) => {
      setTurn({ question: message, text: '', steps: [] });
      const update = (change: (current: Turn) => Turn) =>
        setTurn((current) => (current ? change(current) : current));
      await streamAnswer(conversationId, message, {
        onToken: (text) => update((current) => ({ ...current, text: current.text + text })),
        onStep: (step) =>
          update((current) => ({
            ...current,
            steps: [...current.steps, { ...step, done: false }],
          })),
        onStepResult: (step) =>
          update((current) => ({
            ...current,
            steps: current.steps.map((entry) =>
              entry.index === step.index
                ? { ...entry, done: true, ok: step.ok, result: step.result }
                : entry,
            ),
          })),
      });
    },
    onSettled: async (_data, error) => {
      // The stored thread replaces the live turn only once it has been reloaded,
      // so the question and answer never blink out between the two.
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['assistant', 'conversation', conversationId] }),
        queryClient.invalidateQueries({ queryKey: ['assistant', 'conversations'] }),
      ]);
      setTurn(null);
      if (error) {
        toast.error(
          strings.assistantPage.theAssistantCouldNotAnswer,
          error instanceof Error ? error.message : strings.common.unexpectedFailure,
        );
      }
    },
  });

  useEffect(() => {
    bottom.current?.scrollIntoView({ behavior: 'smooth' });
  }, [threadQuery.data?.messages?.length, turn?.text, turn?.steps.length]);

  useEffect(() => {
    try {
      window.localStorage.setItem(RAIL_STATE_KEY, railOpen ? 'open' : 'closed');
    } catch {
      // The preference is a convenience; a failed write is not an error.
    }
  }, [railOpen]);

  // Opening the page from a job starts a conversation anchored to it.
  useEffect(() => {
    if (jobId && !conversationId && statusQuery.data?.available && !openMutation.isPending) {
      openMutation.mutate();
    }
  }, [jobId, conversationId, statusQuery.data?.available]);

  if (statusQuery.isLoading) return <Skeleton className="h-64 rounded-lg" />;

  const status = statusQuery.data;
  if (!status?.available) {
    return (
      <div className="mx-auto max-w-3xl">
        <PageHeader
          breadcrumb={[strings.common.home, strings.common.assistant]}
          title={strings.common.assistant}
        />
        <Card>
          <p className="text-sm">
            {status?.reason || strings.assistantPage.theAssistantIsNotAvailableOnThis}
          </p>
          {!status?.configured ? (
            <p className="mt-2 text-xs text-muted">
              {strings.assistantPage.anAdministratorConfiguresThe}
            </p>
          ) : null}
        </Card>
      </div>
    );
  }

  function submit(event: React.FormEvent) {
    event.preventDefault();
    const message = draft.trim();
    if (!message || !conversationId) return;
    setDraft('');
    askMutation.mutate(message);
  }

  const conversations = listQuery.data ?? [];
  const messages = threadQuery.data?.messages ?? [];
  const observables = threadQuery.data?.observables ?? [];

  return (
    <div>
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.assistant]}
        title={strings.common.assistant}
        description={fill(strings.assistantPage.modelOnProviderAnswersAreGroundedIn, {
          model: status.model,
          provider: status.provider,
        })}
        actions={
          <>
            {status.agent_enabled ? (
              <Badge
                tone="warning"
                title={fill(strings.assistantPage.upToMaxstepsToolCallsPerAnswer, {
                  maxsteps: status.max_steps,
                })}
              >
                {strings.assistantPage.agentMode}
              </Badge>
            ) : null}
            {status.allow_writes ? (
              <Badge tone="danger">{strings.assistantPage.writesAllowed}</Badge>
            ) : null}
            <Button
              variant="primary"
              loading={openMutation.isPending}
              onClick={() => openMutation.mutate()}
              icon={<Plus className="h-4 w-4" aria-hidden />}
            >
              {strings.assistantPage.newConversation}
            </Button>
          </>
        }
      />

      {/* The three rails fill the window rather than the document: a chat that
          scrolls the whole page loses its composer off the bottom. The side rails
          only exist from lg up, so the column template is responsive too: below
          lg the chat takes the full width, instead of landing in the rail's column. */}
      <div
        className={`grid h-[calc(100vh-var(--topbar-height)-11rem)] min-h-[32rem] grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-[minmax(0,1fr)_var(--assistant-aside)] ${
          railOpen
            ? 'lg:grid-cols-[var(--assistant-rail)_minmax(0,1fr)_var(--assistant-aside)]'
            : ''
        }`}
      >
        <nav
          aria-label={strings.assistantPage.conversations}
          className={`min-h-0 flex-col ${railOpen ? 'hidden lg:flex' : 'hidden'}`}
        >
          <p className="mb-2 px-1 text-[11px] font-semibold uppercase tracking-wide text-faint">
            {strings.assistantPage.conversations}
          </p>
          {listQuery.isLoading ? (
            <Skeleton className="h-40 rounded-lg" />
          ) : conversations.length === 0 ? (
            <p className="px-1 text-xs text-faint">
              {strings.assistantPage.noneYetStartOneToAskAboutAJob}
            </p>
          ) : (
            <ul className="min-h-0 flex-1 space-y-0.5 overflow-y-auto pr-1">
              {conversations.map((conversation) => {
                const active = conversation.id === conversationId;
                return (
                  <li key={conversation.id} className="group flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => select(conversation.id)}
                      aria-current={active ? 'true' : undefined}
                      className={`min-w-0 flex-1 rounded-lg px-2.5 py-2 text-left transition-colors duration-fast ease-out focus-visible:shadow-focus focus-visible:outline-none ${
                        active
                          ? 'bg-primary-soft text-primary'
                          : 'text-muted hover:bg-surface-hover hover:text-content'
                      }`}
                    >
                      <span className="block truncate text-sm" title={conversation.title}>
                        {conversation.title}
                      </span>
                      <span className="block text-[11px] text-faint">
                        {formatRelative(conversation.updated_at)}
                      </span>
                    </button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="opacity-0 transition-opacity group-hover:opacity-100"
                      aria-label={fill(strings.assistantPage.deleteTheConversationTitle, {
                        title: conversation.title,
                      })}
                      onClick={() => {
                        if (
                          window.confirm(
                            fill(strings.assistantPage.deleteTitle, { title: conversation.title }),
                          )
                        ) {
                          removeMutation.mutate(conversation.id);
                        }
                      }}
                      icon={<Trash2 className="h-3.5 w-3.5" aria-hidden />}
                    />
                  </li>
                );
              })}
            </ul>
          )}
        </nav>

        <section className="card flex min-h-0 flex-col overflow-hidden">
          {/* The chat's own bar: it holds the rail toggle, and the picker that
              replaces the rail while it is hidden. */}
          <header className="flex items-center gap-2 border-b border-border-subtle px-3 py-2">
            <Button
              variant="ghost"
              size="sm"
              aria-label={
                railOpen
                  ? strings.assistantPage.hideTheConversationList
                  : strings.assistantPage.showTheConversationList
              }
              aria-expanded={railOpen}
              onClick={() => setRailOpen((open) => !open)}
              icon={
                railOpen ? (
                  <PanelLeftClose className="h-4 w-4" aria-hidden />
                ) : (
                  <PanelLeftOpen className="h-4 w-4" aria-hidden />
                )
              }
            />
            {railOpen ? (
              <span
                className="min-w-0 truncate text-sm font-medium"
                title={conversations.find((entry) => entry.id === conversationId)?.title}
              >
                {conversations.find((entry) => entry.id === conversationId)?.title ??
                  strings.assistantPage.noConversation}
              </span>
            ) : (
              <Menu
                align="start"
                trigger={({ open, toggle }) => (
                  <button
                    type="button"
                    onClick={toggle}
                    aria-haspopup="menu"
                    aria-expanded={open}
                    className="flex min-w-0 items-center gap-1.5 rounded-md px-2 py-1 text-sm font-medium transition-colors duration-fast ease-out hover:bg-surface-hover focus-visible:shadow-focus focus-visible:outline-none"
                  >
                    <MessageSquare className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
                    <span
                      className="max-w-72 truncate"
                      title={conversations.find((entry) => entry.id === conversationId)?.title}
                    >
                      {conversations.find((entry) => entry.id === conversationId)?.title ??
                        strings.assistantPage.pickAConversation}
                    </span>
                    <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
                  </button>
                )}
              >
                {({ close }) =>
                  conversations.length === 0 ? (
                    <p className="px-2.5 py-2 text-xs text-muted">
                      {strings.assistantPage.noConversationYet}
                    </p>
                  ) : (
                    <div className="max-h-80 overflow-y-auto">
                      {conversations.map((conversation) => (
                        <MenuItem
                          key={conversation.id}
                          onClick={() => {
                            close();
                            select(conversation.id);
                          }}
                        >
                          <span className="min-w-0">
                            <span className="block truncate" title={conversation.title}>
                              {conversation.title}
                            </span>
                            <span className="block text-[11px] text-faint">
                              {formatRelative(conversation.updated_at)}
                            </span>
                          </span>
                        </MenuItem>
                      ))}
                    </div>
                  )
                }
              </Menu>
            )}
            {conversationId ? (
              <Button
                variant="ghost"
                size="sm"
                className="ml-auto"
                aria-label={strings.assistantPage.deleteThisConversation}
                onClick={() => {
                  const title =
                    conversations.find((entry) => entry.id === conversationId)?.title ?? '';
                  if (window.confirm(fill(strings.assistantPage.deleteTitle, { title })))
                    removeMutation.mutate(conversationId);
                }}
                icon={<Trash2 className="h-3.5 w-3.5" aria-hidden />}
              />
            ) : null}
          </header>

          {!conversationId ? (
            <EmptyState
              icon={<MessageSquare className="h-5 w-5" aria-hidden />}
              title={strings.assistantPage.pickAConversation}
              description={strings.assistantPage.orStartANewOneTheAssistantAnswers}
              action={
                <Button variant="primary" onClick={() => openMutation.mutate()}>
                  {strings.assistantPage.newConversation}
                </Button>
              }
            />
          ) : threadQuery.error ? (
            <div className="p-4">
              <ErrorBanner
                message={
                  threadQuery.error instanceof ApiError
                    ? threadQuery.error.message
                    : strings.assistantPage.theConversationCouldNotBeLoaded
                }
                onRetry={() => void threadQuery.refetch()}
              />
            </div>
          ) : (
            <>
              <ul className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4">
                {messages.length === 0 && !turn ? (
                  <li className="pt-8 text-center text-sm text-faint">
                    {strings.assistantPage.askAboutAJobAnObservableOrWhatThis}
                  </li>
                ) : null}
                {messages.map((message) => (
                  <Bubble key={message.id} message={message} />
                ))}
                {turn ? (
                  <>
                    <li className="flex flex-row-reverse items-start gap-2.5">
                      <Speaker mine />
                      <div className="min-w-0 max-w-[82%] text-right">
                        <div className="inline-block rounded-lg border border-primary-border bg-primary-soft px-3.5 py-2.5 text-left">
                          <p className="whitespace-pre-wrap break-words text-sm leading-relaxed">
                            {turn.question}
                          </p>
                        </div>
                      </div>
                    </li>
                    <li className="flex items-start gap-2.5">
                      <Speaker mine={false} />
                      <div className="min-w-0 max-w-[82%]">
                        <LiveSteps steps={turn.steps} />
                        {turn.text ? (
                          <div className="rounded-lg border border-border bg-surface-raised px-3.5 py-2.5 shadow-sm">
                            <RichText text={turn.text} />
                          </div>
                        ) : (
                          <span
                            className="flex gap-1 py-2"
                            aria-label={strings.assistantPage.theAssistantIsThinking}
                          >
                            {[0, 150, 300].map((delay) => (
                              <span
                                key={delay}
                                className="h-1.5 w-1.5 animate-bounce rounded-pill bg-muted"
                                style={{ animationDelay: `${delay}ms` }}
                              />
                            ))}
                          </span>
                        )}
                      </div>
                    </li>
                  </>
                ) : null}
                <div ref={bottom} />
              </ul>

              <form
                onSubmit={submit}
                className="flex items-end gap-2 border-t border-border-subtle p-3"
              >
                <label className="sr-only" htmlFor="assistant-input">
                  {strings.assistantPage.yourMessage}
                </label>
                <textarea
                  id="assistant-input"
                  rows={1}
                  value={draft}
                  placeholder={strings.assistantPage.askAboutAJobAnObservableOrWhatThis2}
                  maxLength={8000}
                  disabled={askMutation.isPending}
                  onChange={(event) => setDraft(event.target.value)}
                  onKeyDown={(event) => {
                    // Enter sends, Shift+Enter breaks the line: the message is
                    // usually one sentence, so sending is the common case.
                    if (event.key === 'Enter' && !event.shiftKey) {
                      event.preventDefault();
                      submit(event);
                    }
                  }}
                  className="max-h-40 min-h-10 flex-1 resize-none rounded-lg border border-border bg-surface-sunken px-3 py-2 text-sm transition-[border-color,box-shadow] duration-fast ease-out placeholder:text-faint hover:border-border-strong focus:border-primary focus:shadow-accent focus:outline-none disabled:opacity-55"
                />
                <Button
                  type="submit"
                  variant="primary"
                  loading={askMutation.isPending}
                  disabled={!draft.trim()}
                  icon={<Send className="h-4 w-4" aria-hidden />}
                  aria-label={strings.assistantPage.send}
                />
              </form>
            </>
          )}
        </section>

        <aside
          className="hidden min-h-0 flex-col lg:flex"
          aria-label={strings.assistantPage.observablesInThisConversation}
        >
          <p className="mb-2 flex items-center gap-1.5 px-1 text-[11px] font-semibold uppercase tracking-wide text-faint">
            <Search className="h-3 w-3" aria-hidden />
            {strings.assistantPage.lookedAt}
          </p>
          <div className="min-h-0 flex-1 overflow-y-auto pr-1">
            {conversationId ? (
              <TouchedPanel observables={observables} />
            ) : (
              <p className="px-1 text-xs text-faint">
                {strings.assistantPage.openAConversationToSeeWhatItCovered}
              </p>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
