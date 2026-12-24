/** Declared enrichers: an HTTP call written as a form, tried on a value, then offered on the graph. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, Plus, X } from 'lucide-react';
import { useState, type ReactNode } from 'react';

import {
  Badge,
  Button,
  Card,
  ErrorBanner,
  Field,
  Input,
  Select,
  Skeleton,
  Textarea,
  Toggle,
} from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { cn } from '@/lib/cn';
import { fill, strings } from '@/lib/i18n';
import {
  investigationsApi,
  messageOf,
  type Template,
  type TemplateBody,
  type TemplateSpec,
} from './api';

type Pair = [string, string];

const BLANK: TemplateSpec = {
  name: '',
  label: '',
  description: '',
  kinds: ['domain'],
  interaction: 'passive',
  secrets: [],
  request: {
    method: 'GET',
    url: 'https://api.example.com/lookup/{{value}}',
    headers: {},
    params: {},
    body: '',
    timeout: 30,
  },
  response: { expect: 'json', map: { name: 'name' } },
  output: {
    kind: 'domain',
    relation: 'related_to',
    value: 'name',
    is_array: true,
    array_path: 'results',
  },
  retry: { max_retries: 2, backoff_factor: 0.5, retry_on_status: [429, 500, 502, 503, 504] },
};

export function TemplatesTab() {
  const templates = useQuery({
    queryKey: ['investigations', 'templates'],
    queryFn: investigationsApi.templates,
  });
  const [open, setOpen] = useState<string | null>(null);
  if (templates.error) return <ErrorBanner message={messageOf(templates.error)} />;
  if (!templates.data) return <Skeleton className="h-64" />;
  const current = templates.data.find((item) => item.id === open);
  return (
    <div className="grid items-start gap-4 lg:grid-cols-[17rem_minmax(0,1fr)]">
      <Card
        title={strings.templateEditor.declaredEnrichers}
        actions={
          <Button
            size="sm"
            icon={<Plus className="h-4 w-4" aria-hidden />}
            onClick={() => setOpen('new')}
          >
            {strings.common.new}
          </Button>
        }
      >
        {templates.data.length === 0 ? (
          <p className="text-sm text-muted">
            {strings.templateEditor.noneYetDescribeAnHttpApiHereAndIt}
          </p>
        ) : null}
        <ul className="space-y-1">
          {templates.data.map((item) => (
            <li key={item.id}>
              <button
                type="button"
                onClick={() => setOpen(item.id)}
                className={cn(
                  'w-full rounded-md px-2 py-1.5 text-left text-sm hover:bg-surface-hover',
                  open === item.id && 'bg-primary-soft',
                )}
              >
                <span className="flex items-center justify-between gap-2">
                  <span className="truncate" title={item.spec.label}>
                    {item.spec.label}
                  </span>
                  {item.enabled ? null : <Badge>{strings.templateEditor.off}</Badge>}
                </span>
                <span className="text-xs text-faint">{item.spec.kinds.join(', ')}</span>
              </button>
            </li>
          ))}
        </ul>
      </Card>
      {current || open === 'new' ? (
        <TemplateEditor
          key={open}
          template={current}
          onClose={() => setOpen(null)}
          onSaved={setOpen}
        />
      ) : null}
    </div>
  );
}

const toPairs = (values: Record<string, string>): Pair[] => Object.entries(values);
const fromPairs = (rows: Pair[]) =>
  Object.fromEntries(rows.filter(([key]) => key.trim()).map(([k, v]) => [k.trim(), v]));

function TemplateEditor({
  template,
  onClose,
  onSaved,
}: {
  template: Template | undefined;
  onClose: () => void;
  onSaved: (id: string) => void;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const first = template?.spec ?? BLANK;
  const [spec, setSpec] = useState<TemplateSpec>(first);
  const [headers, setHeaders] = useState<Pair[]>(toPairs(first.request.headers));
  const [params, setParams] = useState<Pair[]>(toPairs(first.request.params));
  const [map, setMap] = useState<Pair[]>(toPairs(first.response.map));
  const [kinds, setKinds] = useState(first.kinds.join(', '));
  const [enabled, setEnabled] = useState(template?.enabled ?? true);
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [json, setJson] = useState<string | null>(null);
  const [sample, setSample] = useState({ kind: first.kinds[0] ?? 'domain', value: '' });

  const request = (change: Partial<TemplateSpec['request']>) =>
    setSpec({ ...spec, request: { ...spec.request, ...change } });
  const output = (change: Partial<TemplateSpec['output']>) =>
    setSpec({ ...spec, output: { ...spec.output, ...change } });

  /** The rows being edited, folded back into the declaration. */
  const built = (): TemplateSpec => ({
    ...spec,
    kinds: kinds.split(/[\s,]+/).filter(Boolean),
    request: { ...spec.request, headers: fromPairs(headers), params: fromPairs(params) },
    response: { ...spec.response, map: fromPairs(map) },
  });

  function load(next: TemplateSpec) {
    setSpec(next);
    setHeaders(toPairs(next.request.headers));
    setParams(toPairs(next.request.params));
    setMap(toPairs(next.response.map));
    setKinds(next.kinds.join(', '));
  }

  const typed = () =>
    Object.fromEntries(Object.entries(secrets).filter(([, value]) => value !== ''));
  const reload = () => queryClient.invalidateQueries({ queryKey: ['investigations'] });
  const save = useMutation({
    mutationFn: (body: TemplateBody) => investigationsApi.saveTemplate(template?.id ?? null, body),
    onSuccess: async (saved) => {
      await reload();
      setSecrets({});
      toast.success(
        strings.templateEditor.enricherSaved,
        saved.enabled
          ? strings.templateEditor.itIsInTheRightClickMenu
          : strings.templateEditor.itIsOff,
      );
      onSaved(saved.id);
    },
    onError: (error) => toast.error(strings.templateEditor.theEnricherWasRefused, messageOf(error)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => investigationsApi.removeTemplate(id),
    onSuccess: async () => {
      await reload();
      onClose();
    },
    onError: (error) =>
      toast.error(strings.templateEditor.theEnricherWasNotDeleted, messageOf(error)),
  });
  const trial = useMutation({
    mutationFn: () =>
      investigationsApi.testTemplate({
        spec: built(),
        secrets: typed(),
        template_id: template?.id ?? null,
        ...sample,
      }),
  });

  const fields = map.map(([key]) => key.trim()).filter(Boolean);
  return (
    <div className="min-w-0 space-y-4">
      <Card
        title={template ? template.spec.label : strings.templateEditor.newEnricher}
        actions={
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              if (json === null) {
                setJson(JSON.stringify(built(), null, 2));
                return;
              }
              try {
                const next = JSON.parse(json) as Partial<TemplateSpec>;
                load({
                  ...BLANK,
                  ...next,
                  request: { ...BLANK.request, ...next.request },
                  response: { ...BLANK.response, ...next.response },
                  output: { ...BLANK.output, ...next.output },
                  retry: { ...BLANK.retry, ...next.retry },
                });
                setJson(null);
              } catch (error) {
                toast.error(
                  strings.templateEditor.thisIsNotValidJson,
                  error instanceof Error ? error.message : '',
                );
              }
            }}
          >
            {json === null
              ? strings.templateEditor.editAsJson
              : strings.templateEditor.backToTheForm}
          </Button>
        }
      >
        {json !== null ? (
          <Textarea
            aria-label={strings.templateEditor.declarationAsJson}
            className="font-mono text-xs"
            rows={28}
            value={json}
            onChange={(event) => setJson(event.target.value)}
          />
        ) : (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              save.mutate({ spec: built(), enabled, secrets: typed() });
            }}
          >
            <div className="grid gap-x-3 sm:grid-cols-2">
              <Field label={strings.templateEditor.label} htmlFor="tpl-label" required>
                <Input
                  id="tpl-label"
                  required
                  maxLength={80}
                  value={spec.label}
                  onChange={(e) => setSpec({ ...spec, label: e.target.value })}
                />
              </Field>
              <Field label={strings.common.name} htmlFor="tpl-name" required>
                <Input
                  id="tpl-name"
                  required
                  pattern="[a-z][a-z0-9_]{0,43}"
                  title={strings.templateEditor.lowerCaseLettersDigitsUnderscores}
                  value={spec.name}
                  onChange={(e) => setSpec({ ...spec, name: e.target.value })}
                />
              </Field>
              <Field
                label={strings.templateEditor.runsOnTheseKinds}
                htmlFor="tpl-kinds"
                required
                hint={strings.templateEditor.separatedByCommas}
              >
                <Input
                  id="tpl-kinds"
                  required
                  value={kinds}
                  onChange={(e) => setKinds(e.target.value)}
                />
              </Field>
              <Field label={strings.templateEditor.contactWithTheTarget} htmlFor="tpl-interaction">
                <Select
                  id="tpl-interaction"
                  value={spec.interaction}
                  onChange={(e) =>
                    setSpec({ ...spec, interaction: e.target.value as TemplateSpec['interaction'] })
                  }
                >
                  <option value="passive">{strings.templateEditor.passiveAsksAThirdParty}</option>
                  <option value="active">
                    {strings.templateEditor.activeReachesTheTargetItself}
                  </option>
                </Select>
              </Field>
            </div>
            <Field label={strings.common.description} htmlFor="tpl-description">
              <Input
                id="tpl-description"
                maxLength={512}
                value={spec.description}
                onChange={(e) => setSpec({ ...spec, description: e.target.value })}
              />
            </Field>

            <Section
              title={strings.templateEditor.request}
              hint={strings.templateEditor.valueKindAndSecretsNameAreFilledIn}
            >
              <div className="grid gap-x-3 sm:grid-cols-[6.5rem_1fr_6rem]">
                <Field label={strings.templateEditor.method} htmlFor="tpl-method">
                  <Select
                    id="tpl-method"
                    value={spec.request.method}
                    onChange={(e) => request({ method: e.target.value as 'GET' | 'POST' })}
                  >
                    <option>GET</option>
                    <option>POST</option>
                  </Select>
                </Field>
                <Field label={strings.templateEditor.address} htmlFor="tpl-url" required>
                  <Input
                    id="tpl-url"
                    required
                    className="font-mono text-xs"
                    value={spec.request.url}
                    onChange={(e) => request({ url: e.target.value })}
                  />
                </Field>
                <Field label={strings.templateEditor.timeoutS} htmlFor="tpl-timeout">
                  <Input
                    id="tpl-timeout"
                    type="number"
                    min={1}
                    max={120}
                    value={spec.request.timeout}
                    onChange={(e) => request({ timeout: Number(e.target.value) })}
                  />
                </Field>
              </div>
              <Pairs
                label={strings.templateEditor.headers}
                rows={headers}
                onChange={setHeaders}
                names={['name', 'value']}
              />
              <Pairs
                label={strings.templateEditor.queryParameters}
                rows={params}
                onChange={setParams}
                names={['name', 'value']}
              />
              {spec.request.method === 'POST' ? (
                <Field label={strings.templateEditor.body} htmlFor="tpl-body">
                  <Textarea
                    id="tpl-body"
                    rows={4}
                    className="font-mono text-xs"
                    value={spec.request.body}
                    onChange={(e) => request({ body: e.target.value })}
                  />
                </Field>
              ) : null}
            </Section>

            <Section
              title={strings.templateEditor.secrets}
              hint={strings.templateEditor.storedEncryptedNeverShownAgainAn}
            >
              {spec.secrets.map((secret, index) => (
                <div key={index} className="mb-2 flex flex-wrap items-center gap-2">
                  <Input
                    className="h-8 w-40 text-xs"
                    aria-label={strings.templateEditor.nameOfTheSecret}
                    placeholder={strings.templateEditor.apiKey}
                    value={secret.name}
                    onChange={(event) =>
                      setSpec({
                        ...spec,
                        secrets: spec.secrets.map((item, at) =>
                          at === index ? { ...item, name: event.target.value } : item,
                        ),
                      })
                    }
                  />
                  <Input
                    className="h-8 w-64 text-xs"
                    type="password"
                    autoComplete="new-password"
                    aria-label={fill(strings.templateEditor.valueOfName, {
                      name: secret.name || strings.templateEditor.theSecret,
                    })}
                    placeholder={
                      template?.secrets_set.includes(secret.name)
                        ? strings.templateEditor.stored
                        : strings.templateEditor.value
                    }
                    value={secrets[secret.name] ?? ''}
                    onChange={(event) =>
                      setSecrets({ ...secrets, [secret.name]: event.target.value })
                    }
                  />
                  <Remove
                    label={strings.templateEditor.removeTheSecret}
                    onClick={() =>
                      setSpec({ ...spec, secrets: spec.secrets.filter((_, at) => at !== index) })
                    }
                  />
                </div>
              ))}
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() =>
                  setSpec({
                    ...spec,
                    secrets: [...spec.secrets, { name: '', required: true, description: '' }],
                  })
                }
              >
                {strings.templateEditor.addASecret}
              </Button>
            </Section>

            <Section
              title={strings.templateEditor.answer}
              hint={strings.templateEditor.eachFieldTakesADottedPathInOneResult}
            >
              <div className="grid gap-x-3 sm:grid-cols-3">
                <Field label={strings.templateEditor.format} htmlFor="tpl-expect">
                  <Select
                    id="tpl-expect"
                    value={spec.response.expect}
                    onChange={(e) =>
                      setSpec({
                        ...spec,
                        response: {
                          ...spec.response,
                          expect: e.target.value as 'json' | 'xml' | 'text',
                        },
                      })
                    }
                  >
                    <option value="json">{strings.common.json}</option>
                    <option value="xml">{strings.templateEditor.xml}</option>
                    <option value="text">{strings.templateEditor.textByLines}</option>
                  </Select>
                </Field>
                <Field label={strings.templateEditor.results} htmlFor="tpl-array">
                  <Select
                    id="tpl-array"
                    value={spec.output.is_array ? 'many' : 'one'}
                    onChange={(e) => output({ is_array: e.target.value === 'many' })}
                  >
                    <option value="many">{strings.templateEditor.aList}</option>
                    <option value="one">{strings.templateEditor.aSingleOne}</option>
                  </Select>
                </Field>
                {spec.output.is_array ? (
                  <Field label={strings.templateEditor.pathOfTheList} htmlFor="tpl-path">
                    <Input
                      id="tpl-path"
                      className="font-mono text-xs"
                      placeholder={strings.templateEditor.theAnswerItself}
                      value={spec.output.array_path}
                      onChange={(e) => output({ array_path: e.target.value })}
                    />
                  </Field>
                ) : null}
              </div>
              <Pairs
                label={strings.templateEditor.fieldsKept}
                rows={map}
                onChange={setMap}
                names={['field', strings.templateEditor.pathInTheAnswer]}
              />
            </Section>

            <Section title={strings.templateEditor.whatItAddsToTheGraph}>
              <div className="grid gap-x-3 sm:grid-cols-3">
                <Field label={strings.templateEditor.valueOfTheNode} htmlFor="tpl-value">
                  <Select
                    id="tpl-value"
                    value={spec.output.value}
                    onChange={(e) => output({ value: e.target.value })}
                  >
                    {[...new Set([...fields, spec.output.value])].map((field) => (
                      <option key={field}>{field}</option>
                    ))}
                  </Select>
                </Field>
                <Field label={strings.templateEditor.kindOfTheNode} htmlFor="tpl-kind" required>
                  <Input
                    id="tpl-kind"
                    required
                    list="inv-kinds"
                    value={spec.output.kind}
                    onChange={(e) => output({ kind: e.target.value })}
                  />
                </Field>
                <Field label={strings.common.relation} htmlFor="tpl-relation" required>
                  <Input
                    id="tpl-relation"
                    required
                    list="inv-relations"
                    value={spec.output.relation}
                    onChange={(e) => output({ relation: e.target.value })}
                  />
                </Field>
              </div>
            </Section>

            <div className="flex flex-wrap items-center gap-4 border-t border-border-subtle pt-4">
              <Button type="submit" variant="primary" loading={save.isPending}>
                {strings.templateEditor.saveTheEnricher}
              </Button>
              <Toggle label={strings.common.on} checked={enabled} onChange={setEnabled} />
              {template ? (
                <Button
                  type="button"
                  variant="danger"
                  className="ml-auto"
                  onClick={() => {
                    if (
                      window.confirm(
                        fill(strings.templateEditor.deleteLabelWhatItFoundStays, {
                          label: template.spec.label,
                        }),
                      )
                    )
                      remove.mutate(template.id);
                  }}
                >
                  {strings.common.delete}
                </Button>
              ) : null}
            </div>
          </form>
        )}
      </Card>

      {json === null ? (
        <Card
          title={strings.templateEditor.tryIt}
          description={strings.templateEditor.oneRealRequestWithWhatIsInTheForm}
        >
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              trial.mutate();
            }}
          >
            <Input
              className="h-8 w-32 text-xs"
              list="inv-kinds"
              required
              aria-label={strings.templateEditor.kindToTry}
              value={sample.kind}
              onChange={(e) => setSample({ ...sample, kind: e.target.value })}
            />
            <Input
              className="h-8 w-64 text-xs"
              required
              aria-label={strings.templateEditor.valueToTry}
              placeholder={strings.templateEditor.exampleCom}
              value={sample.value}
              onChange={(e) => setSample({ ...sample, value: e.target.value })}
            />
            <Button
              type="submit"
              size="sm"
              loading={trial.isPending}
              icon={<Play className="h-4 w-4" aria-hidden />}
            >
              {strings.templateEditor.try}
            </Button>
          </form>
          {trial.error ? (
            <p className="mt-3 text-sm text-danger">{messageOf(trial.error)}</p>
          ) : null}
          {trial.data ? (
            <div className="mt-3 space-y-3 text-sm">
              <p>
                {trial.data.status !== null
                  ? fill(strings.templateEditor.httpStatus, { status: trial.data.status })
                  : ''}
                {trial.data.error ? (
                  <span className="text-danger">{trial.data.error}</span>
                ) : (
                  fill(
                    trial.data.total === 1
                      ? strings.templateEditor.totalResult
                      : strings.templateEditor.totalResults,
                    { total: trial.data.total },
                  )
                )}
              </p>
              {trial.data.results.length > 0 ? (
                <pre
                  data-trial="results"
                  className="max-h-64 overflow-auto rounded-md bg-surface-sunken p-3 text-xs"
                >
                  {JSON.stringify(trial.data.results, null, 2)}
                </pre>
              ) : null}
              {trial.data.preview ? (
                <details>
                  <summary className="cursor-pointer text-xs text-muted">
                    {strings.templateEditor.rawAnswer}
                  </summary>
                  <pre className="mt-2 max-h-64 overflow-auto rounded-md bg-surface-sunken p-3 text-xs">
                    {trial.data.preview}
                  </pre>
                </details>
              ) : null}
            </div>
          ) : null}
        </Card>
      ) : null}
    </div>
  );
}

function Section({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <fieldset className="mb-4 border-t border-border-subtle pt-3">
      <legend className="float-left mb-1 w-full text-sm font-semibold">{title}</legend>
      <div className="clear-both">
        {hint ? <p className="mb-3 text-xs text-muted">{hint}</p> : null}
        {children}
      </div>
    </fieldset>
  );
}

function Remove({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <Button
      type="button"
      size="sm"
      variant="ghost"
      className="w-8 px-0"
      aria-label={label}
      onClick={onClick}
    >
      <X className="h-4 w-4" aria-hidden />
    </Button>
  );
}

function Pairs({
  label,
  rows,
  names,
  onChange,
}: {
  label: string;
  rows: Pair[];
  names: Pair;
  onChange: (rows: Pair[]) => void;
}) {
  const edit = (index: number, row: Pair) =>
    onChange(rows.map((item, at) => (at === index ? row : item)));
  return (
    <div className="mb-4">
      <p className="field-label">{label}</p>
      {rows.map(([key, value], index) => (
        <div key={index} className="mb-1.5 flex gap-2">
          <Input
            className="h-8 w-2/5 text-xs"
            aria-label={`${label}, ${names[0]}`}
            placeholder={names[0]}
            value={key}
            onChange={(event) => edit(index, [event.target.value, value])}
          />
          <Input
            className="h-8 font-mono text-xs"
            aria-label={`${label}, ${names[1]}`}
            placeholder={names[1]}
            value={value}
            onChange={(event) => edit(index, [key, event.target.value])}
          />
          <Remove
            label={fill(strings.templateEditor.removeFromLabel, { label: label.toLowerCase() })}
            onClick={() => onChange(rows.filter((_, at) => at !== index))}
          />
        </div>
      ))}
      <Button type="button" size="sm" variant="ghost" onClick={() => onChange([...rows, ['', '']])}>
        {strings.common.add}
      </Button>
    </div>
  );
}
