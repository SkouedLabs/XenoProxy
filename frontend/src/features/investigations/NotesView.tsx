/** The analyses of a case: Markdown documents beside the graph. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FileText, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';

import {
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Input,
  Segmented,
  Skeleton,
  Textarea,
} from '@/components/ui';
import { Markdown } from '@/components/ui/Markdown';
import { useToast } from '@/components/ui/Toast';
import { cn } from '@/lib/cn';
import { formatRelative } from '@/lib/format';
import { strings } from '@/lib/i18n';
import { investigationsApi, messageOf, type Note } from './api';

export function NotesView({
  investigationId,
  canWrite,
}: {
  investigationId: string;
  canWrite: boolean;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const key = ['investigations', 'notes', investigationId];
  const notes = useQuery({
    queryKey: key,
    queryFn: () => investigationsApi.notes(investigationId),
  });
  /** An id, `new`, or null for the most recent one. */
  const [open, setOpen] = useState<string | null>(null);
  const [dirty, setDirty] = useState(false);
  const current =
    open === 'new' ? undefined : (notes.data?.find((note) => note.id === open) ?? notes.data?.[0]);

  const save = useMutation({
    mutationFn: (input: { id: string | null; title: string; body: string }) =>
      investigationsApi.saveNote(investigationId, input.id, {
        title: input.title,
        body: input.body,
      }),
    onSuccess: async (note) => {
      await queryClient.invalidateQueries({ queryKey: key });
      setDirty(false);
      setOpen(note.id);
      toast.success(strings.notesView.analysisSaved);
    },
    onError: (error) => toast.error(strings.notesView.theAnalysisWasNotSaved, messageOf(error)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => investigationsApi.removeNote(investigationId, id),
    onSuccess: () => {
      setOpen(null);
      setDirty(false);
      void queryClient.invalidateQueries({ queryKey: key });
    },
    onError: (error) => toast.error(strings.notesView.theAnalysisWasNotDeleted, messageOf(error)),
  });

  function go(next: string) {
    if (dirty && !window.confirm(strings.notesView.leaveWithoutSavingThisAnalysis)) return;
    setDirty(false);
    setOpen(next);
  }

  if (notes.isLoading) return <Skeleton className="h-64" />;
  if (notes.error)
    return <ErrorBanner message={messageOf(notes.error)} onRetry={() => void notes.refetch()} />;
  const list = notes.data ?? [];

  return (
    <div className="grid gap-3 lg:grid-cols-[16rem_minmax(0,1fr)]">
      <Card
        title={strings.common.analyses}
        actions={
          canWrite ? (
            <Button
              size="sm"
              icon={<Plus className="h-4 w-4" aria-hidden />}
              onClick={() => go('new')}
            >
              {strings.common.new}
            </Button>
          ) : undefined
        }
      >
        {list.length === 0 ? <p className="text-sm text-muted">{strings.common.noneYet}</p> : null}
        <ul className="space-y-1">
          {list.map((note) => (
            <li key={note.id}>
              <button
                type="button"
                onClick={() => go(note.id)}
                aria-current={current?.id === note.id}
                className={cn(
                  'w-full rounded-md px-2 py-1.5 text-left text-sm hover:bg-surface-hover',
                  current?.id === note.id && 'bg-primary-soft',
                )}
              >
                <span className="block truncate" title={note.title}>
                  {note.title}
                </span>
                <span className="text-xs text-faint">
                  {note.updated_by} · {formatRelative(note.updated_at)}
                </span>
              </button>
            </li>
          ))}
        </ul>
      </Card>
      {current || open === 'new' ? (
        <Editor
          key={current?.id ?? 'new'}
          note={current}
          canWrite={canWrite}
          saving={save.isPending}
          onDirty={() => setDirty(true)}
          onSave={(title, body) => save.mutate({ id: current?.id ?? null, title, body })}
          onDelete={(id) => {
            if (window.confirm(strings.notesView.deleteThisAnalysis)) remove.mutate(id);
          }}
        />
      ) : (
        <EmptyState
          title={strings.notesView.noAnalysisYet}
          description={strings.notesView.writeWhatTheGraphShowsInMarkdown}
          icon={<FileText className="h-5 w-5" aria-hidden />}
        />
      )}
    </div>
  );
}

function Editor({
  note,
  canWrite,
  saving,
  onDirty,
  onSave,
  onDelete,
}: {
  note: Note | undefined;
  canWrite: boolean;
  saving: boolean;
  onDirty: () => void;
  onSave: (title: string, body: string) => void;
  onDelete: (id: string) => void;
}) {
  const [title, setTitle] = useState(note?.title ?? '');
  const [body, setBody] = useState(note?.body ?? '');
  const [mode, setMode] = useState<'write' | 'read'>(note || !canWrite ? 'read' : 'write');
  return (
    <Card>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          onSave(title.trim(), body);
        }}
      >
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <Input
            className="min-w-48 flex-1"
            aria-label={strings.notesView.title}
            placeholder={strings.notesView.title}
            value={title}
            maxLength={160}
            required
            readOnly={!canWrite}
            onChange={(event) => {
              setTitle(event.target.value);
              onDirty();
            }}
          />
          <Segmented
            label={strings.notesView.mode}
            value={mode}
            onChange={setMode}
            options={[
              { value: 'write', label: strings.notesView.write },
              { value: 'read', label: strings.notesView.read },
            ]}
          />
          {canWrite ? (
            <Button type="submit" variant="primary" loading={saving}>
              {strings.common.save}
            </Button>
          ) : null}
          {canWrite && note ? (
            <Button
              variant="ghost"
              aria-label={strings.notesView.deleteTheAnalysis}
              icon={<Trash2 className="h-4 w-4" aria-hidden />}
              type="button"
              onClick={() => onDelete(note.id)}
            />
          ) : null}
        </div>
        {mode === 'write' ? (
          <Textarea
            rows={22}
            aria-label={strings.notesView.analysisInMarkdown}
            value={body}
            maxLength={200_000}
            readOnly={!canWrite}
            onChange={(event) => {
              setBody(event.target.value);
              onDirty();
            }}
          />
        ) : (
          <Markdown source={body || '*Empty.*'} className="min-h-64" />
        )}
      </form>
    </Card>
  );
}
