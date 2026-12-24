/** Import in two steps: read the file, then keep, correct or drop each value. */

import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';

import { Badge, Button, Field, Input, Select, Textarea } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import {
  investigationsApi,
  messageOf,
  type ImportEntity,
  type ImportFormat,
  type ImportRelation,
} from './api';
import { Dialog } from '@/components/ui/Dialog';
import { fill, strings } from '@/lib/i18n';

const MAX_BYTES = 1_500_000;

interface Row extends ImportEntity {
  keep: boolean;
}

export function ImportDialog({
  investigationId,
  initial,
  onClose,
  onDone,
}: {
  investigationId: string;
  initial: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const toast = useToast();
  const [content, setContent] = useState(initial);
  const [format, setFormat] = useState<ImportFormat>('txt');
  const [rows, setRows] = useState<Row[] | null>(null);
  const [relations, setRelations] = useState<ImportRelation[]>([]);

  const preview = useMutation({
    mutationFn: () => investigationsApi.previewImport(investigationId, format, content),
    onSuccess: (result) => {
      setRows(result.entities.map((entity) => ({ ...entity, keep: !entity.error })));
      setRelations(result.relations);
    },
  });
  const run = useMutation({
    mutationFn: (kept: Row[]) => {
      const refs = new Set(kept.map((row) => row.ref));
      return investigationsApi.runImport(
        investigationId,
        kept.map(({ ref, value, kind, note, flag, props, x, y }) => ({
          ref,
          value,
          kind,
          note: note ?? '',
          flag: flag || null,
          props: props ?? {},
          x: x ?? null,
          y: y ?? null,
        })),
        relations.filter((item) => refs.has(item.source) && refs.has(item.target)),
      );
    },
    onSuccess: (result) => {
      toast.success(
        strings.importDialog.importDone,
        fill(strings.importDialog.createdNodesAddedExistingAlready, {
          created: result.created,
          existing: result.existing,
          skipped: result.skipped,
          relations: result.relations,
        }),
      );
      onDone();
    },
  });

  async function readFile(file: File | undefined) {
    if (!file) return;
    if (file.size > MAX_BYTES) {
      toast.error(
        strings.importDialog.theFileIsTooLarge,
        strings.importDialog.anImportIsAtMost15Mb,
      );
      return;
    }
    const extension = file.name.split('.').pop()?.toLowerCase();
    setFormat(extension === 'json' || extension === 'csv' ? extension : 'txt');
    setContent(await file.text());
  }

  const kept = rows?.filter((row) => row.keep && row.kind.trim()) ?? [];
  const change = (index: number, patch: Partial<Row>) =>
    setRows(
      (current) => current?.map((row, at) => (at === index ? { ...row, ...patch } : row)) ?? null,
    );
  const error = preview.error ?? run.error;

  return (
    <Dialog title={strings.importDialog.importIntoThisGraph} onClose={onClose}>
      {error ? (
        <p className="mb-3 text-sm text-danger" role="alert">
          {messageOf(error)}
        </p>
      ) : null}
      {rows === null ? (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            preview.mutate();
          }}
        >
          <div className="flex flex-wrap gap-3">
            <Field label={strings.importDialog.file} htmlFor="import-file" className="flex-1">
              <Input
                id="import-file"
                type="file"
                accept=".txt,.csv,.json"
                className="py-1"
                onChange={(event) => void readFile(event.target.files?.[0])}
              />
            </Field>
            <Field label={strings.importDialog.format} htmlFor="import-format">
              <Select
                id="import-format"
                value={format}
                onChange={(event) => setFormat(event.target.value as ImportFormat)}
              >
                <option value="txt">{strings.importDialog.textOneValueALine}</option>
                <option value="csv">{strings.importDialog.csv}</option>
                <option value="json">{strings.common.json}</option>
              </Select>
            </Field>
          </div>
          <Field
            label={strings.importDialog.content}
            htmlFor="import-content"
            hint={strings.importDialog.csvColumnsValueAndOptionallyKindNote}
          >
            <Textarea
              id="import-content"
              rows={10}
              value={content}
              required
              onChange={(event) => setContent(event.target.value)}
            />
          </Field>
          <Button type="submit" variant="primary" loading={preview.isPending}>
            {strings.importDialog.preview}
          </Button>
        </form>
      ) : (
        <>
          <p className="mb-2 text-sm text-muted">
            {fill(strings.importDialog.countOfCount2ValuesKeptCount3, {
              count: kept.length,
              count2: rows.length,
              count3: relations.length,
            })}
          </p>
          <div className="max-h-[52vh] overflow-auto rounded-md border border-border-subtle">
            <table className="w-full text-left text-sm">
              <thead className="sticky top-0 bg-surface-raised text-xs text-muted">
                <tr>
                  <th className="w-8 px-3 py-2">
                    <input
                      type="checkbox"
                      aria-label={strings.importDialog.keepEveryValue}
                      checked={rows.every((row) => row.keep)}
                      onChange={(event) => {
                        const keep = event.target.checked;
                        setRows(rows.map((row) => ({ ...row, keep })));
                      }}
                    />
                  </th>
                  <th className="px-3 py-2 font-medium">{strings.common.value}</th>
                  <th className="w-44 px-3 py-2 font-medium">{strings.common.kind}</th>
                  <th className="w-32 px-3 py-2" />
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {rows.map((row, index) => (
                  <tr key={index} className={row.keep ? '' : 'opacity-50'}>
                    <td className="px-3 py-1">
                      <input
                        type="checkbox"
                        aria-label={fill(strings.importDialog.keepValue, { value: row.value })}
                        checked={row.keep}
                        onChange={(event) => change(index, { keep: event.target.checked })}
                      />
                    </td>
                    <td className="px-3 py-1 [overflow-wrap:anywhere]">{row.value}</td>
                    <td className="px-3 py-1">
                      <Input
                        list="inv-dialog-kinds"
                        className="h-8 text-xs"
                        aria-label={fill(strings.importDialog.kindOfValue, { value: row.value })}
                        value={row.kind}
                        maxLength={32}
                        onChange={(event) => change(index, { kind: event.target.value })}
                      />
                    </td>
                    <td className="px-3 py-1">
                      {row.error ? (
                        <Badge tone="danger" title={row.error}>
                          {strings.importDialog.notRecognised}
                        </Badge>
                      ) : row.exists ? (
                        <Badge>{strings.importDialog.alreadyThere}</Badge>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <datalist id="inv-dialog-kinds">
            {[...new Set(rows.map((row) => row.kind).filter(Boolean))].map((kind) => (
              <option key={kind} value={kind} />
            ))}
          </datalist>
          <div className="mt-3 flex gap-2">
            <Button
              variant="primary"
              loading={run.isPending}
              disabled={kept.length === 0}
              onClick={() => run.mutate(kept)}
            >
              {fill(strings.importDialog.importCountValues, { count: kept.length })}
            </Button>
            <Button variant="ghost" onClick={() => setRows(null)}>
              {strings.importDialog.back}
            </Button>
          </div>
        </>
      )}
    </Dialog>
  );
}
