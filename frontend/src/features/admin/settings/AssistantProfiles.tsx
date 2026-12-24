/**
 * Saved connections to an inference server.
 *
 * A profile answers *where the model is and how it answers*; the section below
 * it answers *what the assistant is allowed to do*. Keeping them apart is what
 * lets an operator keep a local Ollama and a hosted gateway side by side and
 * switch between them without touching a single policy field.
 *
 * The key and the header values are never sent back by the API, so the form
 * starts empty and an empty submission keeps what is stored. Header names are
 * returned in the clear, which is enough to show the shape of a profile.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, ListRestart, Pencil, Plug, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';

import {
  Badge,
  Button,
  EmptyState,
  Field,
  Input,
  Select,
  Skeleton,
  Textarea,
} from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError } from '@/lib/api-client';
import { fill, strings } from '@/lib/i18n';
import type { AssistantProfile, AssistantProfileWrite } from '@/lib/types';
import { settingsApi } from './api';

/**
 * The assistant fields a connection owns.
 *
 * They stay in the settings model so an instance with no profile keeps
 * working exactly as before, but the form stops offering them once profiles
 * exist: two places to set the same address is how they end up disagreeing.
 */
export const PROFILE_OWNED = [
  'provider',
  'base_url',
  'api_key',
  'headers',
  'model',
  'timeout',
  'temperature',
  'top_p',
  'max_tokens',
  'context_tokens',
] as const;

const BLANK: AssistantProfileWrite = {
  name: '',
  provider: 'openai',
  base_url: '',
  model: '',
  timeout: 120,
  temperature: 0.2,
  top_p: 0.95,
  max_tokens: 2048,
  context_tokens: 0,
  api_key: '',
};

/** Headers are edited as `Name: value` lines, which is how they are read. */
function parseHeaders(text: string): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const line of text.split('\n')) {
    const index = line.indexOf(':');
    if (index <= 0) continue;
    const name = line.slice(0, index).trim();
    const value = line.slice(index + 1).trim();
    if (name) headers[name] = value;
  }
  return headers;
}

export function AssistantProfiles() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState<string | 'new' | null>(null);
  const [draft, setDraft] = useState<AssistantProfileWrite>(BLANK);
  const [headerText, setHeaderText] = useState('');
  const [probe, setProbe] = useState<{ ok: boolean; detail: string } | null>(null);
  // What the server said it serves, so the model is chosen rather than typed.
  const [models, setModels] = useState<string[]>([]);

  const query = useQuery({
    queryKey: ['admin', 'assistant-profiles'],
    queryFn: settingsApi.listProfiles,
  });

  function invalidate() {
    void queryClient.invalidateQueries({ queryKey: ['admin', 'assistant-profiles'] });
    void queryClient.invalidateQueries({ queryKey: ['admin', 'settings'] });
  }

  function fail(title: string) {
    return (error: unknown) =>
      toast.error(
        title,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
  }

  const saveMutation = useMutation({
    mutationFn: (payload: AssistantProfileWrite) =>
      editing && editing !== 'new'
        ? settingsApi.updateProfile(editing, payload)
        : settingsApi.createProfile(payload),
    onSuccess: (profile) => {
      toast.success(fill(strings.assistantProfiles.nameSaved, { name: profile.name }));
      setEditing(null);
      setProbe(null);
      invalidate();
    },
    onError: fail(strings.assistantProfiles.theConnectionWasRefused),
  });

  const activateMutation = useMutation({
    mutationFn: settingsApi.activateProfile,
    onSuccess: (profile) => {
      toast.success(fill(strings.assistantProfiles.nameIsNowInUse, { name: profile.name }));
      invalidate();
    },
    onError: fail(strings.assistantProfiles.theConnectionCouldNotBeActivated),
  });

  const deleteMutation = useMutation({
    mutationFn: settingsApi.deleteProfile,
    onSuccess: (result) => {
      toast.success(result.message);
      invalidate();
    },
    onError: fail(strings.assistantProfiles.theConnectionCouldNotBeDeleted),
  });

  const modelsMutation = useMutation({
    mutationFn: () =>
      settingsApi.listModels({
        provider: draft.provider,
        base_url: draft.base_url,
        timeout: draft.timeout,
        ...(draft.api_key ? { api_key: draft.api_key } : {}),
        ...(editing && editing !== 'new' ? { profile_id: editing } : {}),
        ...(Object.keys(parseHeaders(headerText)).length > 0
          ? { headers: parseHeaders(headerText) }
          : {}),
      }),
    onSuccess: (result) => {
      setModels(result.models);
      if (!result.ok) {
        toast.error(strings.assistantProfiles.theModelsCouldNotBeListed, result.detail);
        return;
      }
      if (result.models.length === 0) {
        toast.error(strings.assistantProfiles.theServerOffersNoModel);
        return;
      }
      toast.success(result.detail);
      // Nothing chosen yet: start on the first rather than leaving it empty.
      if (!draft.model) setDraft((previous) => ({ ...previous, model: result.models[0] ?? '' }));
    },
    onError: fail(strings.assistantProfiles.theModelsCouldNotBeListed),
  });

  const testMutation = useMutation({
    mutationFn: settingsApi.testProfile,
    onSuccess: (result) => {
      setProbe({ ok: result.ok, detail: result.detail });
      if (result.ok && !result.model_present) {
        toast.error(strings.assistantProfiles.theServerAnsweredButItDoesNotOffer);
      }
    },
    onError: fail(strings.assistantProfiles.theConnectionCouldNotBeProbed),
  });

  function startEdit(profile: AssistantProfile) {
    setEditing(profile.id);
    setProbe(null);
    setModels([]);
    setDraft({
      name: profile.name,
      provider: profile.provider,
      base_url: profile.base_url,
      model: profile.model,
      timeout: profile.timeout,
      temperature: profile.temperature,
      top_p: profile.top_p,
      max_tokens: profile.max_tokens,
      context_tokens: profile.context_tokens,
      api_key: '',
    });
    // Values are not returned, so the names come back with an empty value for
    // the operator to fill only if they want to change them.
    setHeaderText(profile.header_names.map((name) => `${name}: `).join('\n'));
  }

  function startCreate() {
    setEditing('new');
    setProbe(null);
    setModels([]);
    setDraft(BLANK);
    setHeaderText('');
  }

  function submit(event: React.FormEvent) {
    event.preventDefault();
    const headers = parseHeaders(headerText);
    // A header left with an empty value is a name the operator did not retype:
    // sending it would blank a stored value they meant to keep.
    const filled = Object.fromEntries(Object.entries(headers).filter(([, value]) => value));
    saveMutation.mutate({
      ...draft,
      ...(Object.keys(filled).length > 0 ? { headers: filled } : {}),
    });
  }

  const profiles = query.data ?? [];

  return (
    <section className="mb-6 rounded-lg border border-border bg-surface-sunken p-4">
      <header className="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold">
            <Plug className="h-4 w-4 text-primary" aria-hidden />
            {strings.assistantProfiles.connections}
          </h3>
          <p className="mt-0.5 text-xs text-muted">
            {strings.assistantProfiles.whereTheModelLivesTheSettingsBelow}
          </p>
        </div>
        <Button
          type="button"
          size="sm"
          onClick={startCreate}
          icon={<Plus className="h-3.5 w-3.5" aria-hidden />}
        >
          {strings.assistantProfiles.addAConnection}
        </Button>
      </header>

      {query.isLoading ? (
        <Skeleton className="h-20 rounded-lg" />
      ) : profiles.length === 0 && editing === null ? (
        <EmptyState
          icon={<Plug className="h-5 w-5" aria-hidden />}
          title={strings.assistantProfiles.noConnectionYet}
          description={strings.assistantProfiles.withoutOneTheAssistantFallsBackToThe}
          action={
            <Button type="button" onClick={startCreate}>
              {strings.assistantProfiles.addAConnection}
            </Button>
          }
        />
      ) : (
        <ul className="space-y-2">
          {profiles.map((profile) => (
            <li
              key={profile.id}
              className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-surface px-3 py-2.5"
            >
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium">{profile.name}</span>
                  {profile.is_active ? (
                    <Badge tone="success">{strings.assistantProfiles.inUse}</Badge>
                  ) : null}
                  <Badge tone="neutral">{profile.provider}</Badge>
                  {profile.api_key_set ? (
                    <Badge tone="info">{strings.assistantProfiles.keyStored}</Badge>
                  ) : null}
                </span>
                <span
                  className="mt-0.5 block truncate font-mono text-xs text-muted"
                  title={`${profile.model || strings.assistantProfiles.noModelSet} · ${profile.base_url || strings.assistantProfiles.noAddressSet}`}
                >
                  {profile.model || strings.assistantProfiles.noModelSet} ·{' '}
                  {profile.base_url || strings.assistantProfiles.noAddressSet}
                </span>
              </span>
              {!profile.is_active ? (
                <Button
                  type="button"
                  size="sm"
                  variant="subtle"
                  loading={activateMutation.isPending}
                  onClick={() => activateMutation.mutate(profile.id)}
                  icon={<Check className="h-3.5 w-3.5" aria-hidden />}
                >
                  {strings.assistantProfiles.use}
                </Button>
              ) : null}
              <Button
                type="button"
                size="sm"
                loading={testMutation.isPending}
                onClick={() => testMutation.mutate(profile.id)}
              >
                {strings.assistantProfiles.test}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                aria-label={fill(strings.assistantProfiles.editName, { name: profile.name })}
                onClick={() => startEdit(profile)}
                icon={<Pencil className="h-3.5 w-3.5" aria-hidden />}
              />
              <Button
                type="button"
                size="sm"
                variant="ghost"
                aria-label={fill(strings.assistantProfiles.deleteName, { name: profile.name })}
                loading={deleteMutation.isPending}
                onClick={() => {
                  if (
                    window.confirm(
                      fill(strings.assistantProfiles.deleteTheConnectionName, {
                        name: profile.name,
                      }),
                    )
                  ) {
                    deleteMutation.mutate(profile.id);
                  }
                }}
                icon={<Trash2 className="h-3.5 w-3.5" aria-hidden />}
              />
            </li>
          ))}
        </ul>
      )}

      {probe ? (
        <p
          className={`mt-3 rounded-lg border p-3 text-sm ${
            probe.ok
              ? 'border-success-border bg-success-soft text-success'
              : 'border-danger-border bg-danger-soft text-danger'
          }`}
          role="status"
        >
          {probe.detail}
        </p>
      ) : null}

      {editing !== null ? (
        <form
          onSubmit={submit}
          className="mt-4 animate-fade-rise rounded-lg border border-primary-border bg-surface p-4"
        >
          <div className="grid gap-x-5 gap-y-1 sm:grid-cols-2">
            <Field label={strings.common.name} htmlFor="profile-name" required>
              <Input
                id="profile-name"
                required
                maxLength={128}
                value={draft.name}
                onChange={(event) => setDraft({ ...draft, name: event.target.value })}
              />
            </Field>
            <Field label={strings.assistantProfiles.apiShape} htmlFor="profile-provider">
              <Select
                id="profile-provider"
                value={draft.provider}
                onChange={(event) =>
                  setDraft({ ...draft, provider: event.target.value as 'ollama' | 'openai' })
                }
              >
                <option value="openai">{strings.assistantProfiles.openaiCompatible}</option>
                <option value="ollama">{strings.assistantProfiles.ollama}</option>
              </Select>
            </Field>
            <Field
              label={strings.assistantProfiles.baseUrl}
              htmlFor="profile-url"
              className="sm:col-span-2"
              hint={strings.assistantProfiles.withoutThePathHttpsOpenrouterAiApiOr}
            >
              <Input
                id="profile-url"
                value={draft.base_url}
                spellCheck={false}
                placeholder="https://openrouter.ai/api"
                onChange={(event) => setDraft({ ...draft, base_url: event.target.value })}
              />
            </Field>
            <Field
              label={strings.assistantProfiles.model}
              htmlFor="profile-model"
              className="sm:col-span-2"
              hint={
                models.length > 0
                  ? fill(strings.assistantProfiles.countOfferedByTheServer, {
                      count: models.length,
                    })
                  : strings.assistantProfiles.setTheAddressAndTheKeyThenListWhat
              }
            >
              <div className="flex gap-2">
                {models.length > 0 ? (
                  <Select
                    id="profile-model"
                    value={draft.model}
                    onChange={(event) => setDraft({ ...draft, model: event.target.value })}
                  >
                    {/* A model configured before the listing may not be in it;
                        keeping it as an option means opening the form does not
                        silently change which model a connection uses. */}
                    {!models.includes(draft.model) && draft.model ? (
                      <option value={draft.model}>
                        {fill(strings.assistantProfiles.modelNotOffered, { model: draft.model })}
                      </option>
                    ) : null}
                    {models.map((model) => (
                      <option key={model} value={model}>
                        {model}
                      </option>
                    ))}
                  </Select>
                ) : (
                  <Input
                    id="profile-model"
                    value={draft.model}
                    spellCheck={false}
                    placeholder={strings.assistantProfiles.baiduErnie55FlashPreviewFree}
                    onChange={(event) => setDraft({ ...draft, model: event.target.value })}
                  />
                )}
                <Button
                  type="button"
                  loading={modelsMutation.isPending}
                  disabled={!draft.base_url.trim()}
                  onClick={() => modelsMutation.mutate()}
                  icon={<ListRestart className="h-3.5 w-3.5" aria-hidden />}
                >
                  {models.length > 0
                    ? strings.common.refresh
                    : strings.assistantProfiles.listModels}
                </Button>
              </div>
            </Field>
            <Field
              label={strings.assistantProfiles.apiKey}
              htmlFor="profile-key"
              className="sm:col-span-2"
              hint={strings.assistantProfiles.leftEmptyTheStoredKeyIsKeptMostLocal}
            >
              <Input
                id="profile-key"
                type="password"
                autoComplete="off"
                value={draft.api_key}
                placeholder={strings.assistantProfiles.sk}
                onChange={(event) => setDraft({ ...draft, api_key: event.target.value })}
              />
            </Field>
            <Field
              label={strings.assistantProfiles.extraHeaders}
              htmlFor="profile-headers"
              className="sm:col-span-2"
              hint={strings.assistantProfiles.onePerLineAsNameValueALineLeft}
            >
              <Textarea
                id="profile-headers"
                rows={3}
                spellCheck={false}
                value={headerText}
                placeholder={strings.assistantProfiles.httpRefererHttpsXenoproxyExampleX}
                onChange={(event) => setHeaderText(event.target.value)}
              />
            </Field>
            <Field label={strings.assistantProfiles.temperature} htmlFor="profile-temperature">
              <Input
                id="profile-temperature"
                type="number"
                step="0.05"
                min={0}
                max={2}
                className="max-w-40"
                value={draft.temperature}
                onChange={(event) =>
                  setDraft({ ...draft, temperature: Number(event.target.value) })
                }
              />
            </Field>
            <Field label={strings.assistantProfiles.topP} htmlFor="profile-top-p">
              <Input
                id="profile-top-p"
                type="number"
                step="0.05"
                min={0}
                max={1}
                className="max-w-40"
                value={draft.top_p}
                onChange={(event) => setDraft({ ...draft, top_p: Number(event.target.value) })}
              />
            </Field>
            <Field label={strings.assistantProfiles.maximumTokens} htmlFor="profile-max-tokens">
              <Input
                id="profile-max-tokens"
                type="number"
                min={64}
                max={32768}
                className="max-w-40"
                value={draft.max_tokens}
                onChange={(event) => setDraft({ ...draft, max_tokens: Number(event.target.value) })}
              />
            </Field>
            <Field
              label={strings.assistantProfiles.contextWindow}
              htmlFor="profile-context"
              hint={strings.assistantProfiles.n0LeavesItToTheServer}
            >
              <Input
                id="profile-context"
                type="number"
                min={0}
                className="max-w-40"
                value={draft.context_tokens}
                onChange={(event) =>
                  setDraft({ ...draft, context_tokens: Number(event.target.value) })
                }
              />
            </Field>
            <Field label={strings.assistantProfiles.timeoutSeconds} htmlFor="profile-timeout">
              <Input
                id="profile-timeout"
                type="number"
                min={5}
                max={900}
                className="max-w-40"
                value={draft.timeout}
                onChange={(event) => setDraft({ ...draft, timeout: Number(event.target.value) })}
              />
            </Field>
          </div>

          <div className="mt-3 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setEditing(null)}>
              {strings.common.cancel}
            </Button>
            <Button type="submit" variant="primary" loading={saveMutation.isPending}>
              {editing === 'new' ? strings.assistantProfiles.addIt : strings.common.save}
            </Button>
          </div>
        </form>
      ) : null}
    </section>
  );
}
