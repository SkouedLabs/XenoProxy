/**
 * The scalar switches and thresholds of one group.
 *
 * These are declared one by one on the backend with their bounds, so the input
 * renders from the declaration and the bounds are shown rather than discovered
 * by being refused.
 */

import { useState } from 'react';

import { Badge, Button, Field, Input, Select } from '@/components/ui';
import { rich, strings } from '@/lib/i18n';
import type { SettingSpec } from '@/lib/types';
import { useUnsavedChanges } from '@/lib/useUnsavedChanges';

export function ScalarSection({
  specs,
  onSave,
  saving,
}: {
  specs: SettingSpec[];
  /** `onSaved` runs once the server accepted the values; a refusal keeps the draft. */
  onSave: (values: Record<string, unknown>, onSaved: () => void) => void;
  saving: boolean;
}) {
  const [draft, setDraft] = useState<Record<string, unknown>>({});

  function valueOf(spec: SettingSpec): unknown {
    return spec.key in draft ? draft[spec.key] : spec.value;
  }

  function set(key: string, value: unknown) {
    setDraft((previous) => ({ ...previous, [key]: value }));
  }

  // Only what actually changed is sent: the endpoint audits every key it is
  // given, and a no-op change in the trail is noise.
  const changed = Object.fromEntries(
    Object.entries(draft).filter(([key, value]) => {
      const spec = specs.find((entry) => entry.key === key);
      return spec && value !== spec.value;
    }),
  );
  useUnsavedChanges(Object.keys(changed).length > 0);

  function submit(event: React.FormEvent) {
    event.preventDefault();
    onSave(changed, () => setDraft({}));
  }

  if (specs.length === 0) {
    return (
      <p className="text-sm text-muted">{strings.scalarSection.nothingIsConfigurableInThisGroup}</p>
    );
  }

  return (
    <form onSubmit={submit}>
      <div className="grid gap-4">
        {specs.map((spec) => {
          const current = valueOf(spec);
          const inputId = `setting-${spec.key}`;
          const bounds =
            spec.type === 'integer' && spec.minimum !== null && spec.maximum !== null
              ? ` (${spec.minimum}–${spec.maximum})`
              : '';

          return (
            <Field
              key={spec.key}
              label={spec.label}
              htmlFor={inputId}
              hint={spec.help_text + bounds}
            >
              {spec.type === 'boolean' ? (
                <label className="flex items-center gap-2 text-sm">
                  <input
                    id={inputId}
                    type="checkbox"
                    className="h-4 w-4"
                    disabled={spec.managed_by_environment}
                    checked={Boolean(current)}
                    onChange={(event) => set(spec.key, event.target.checked)}
                  />
                  {current ? strings.common.on : strings.scalarSection.off}
                </label>
              ) : spec.type === 'choice' ? (
                <Select
                  id={inputId}
                  disabled={spec.managed_by_environment}
                  value={String(current ?? '')}
                  onChange={(event) => set(spec.key, event.target.value)}
                >
                  {spec.choices.map((choice) => (
                    <option key={choice} value={choice}>
                      {choice}
                    </option>
                  ))}
                </Select>
              ) : (
                <Input
                  id={inputId}
                  type={spec.type === 'integer' ? 'number' : 'text'}
                  disabled={spec.managed_by_environment}
                  min={spec.minimum ?? undefined}
                  max={spec.maximum ?? undefined}
                  value={String(current ?? '')}
                  onChange={(event) =>
                    set(
                      spec.key,
                      spec.type === 'integer' ? Number(event.target.value) : event.target.value,
                    )
                  }
                />
              )}

              {spec.managed_by_environment ? (
                <p className="mt-1 text-xs text-muted">
                  <Badge tone="info">{strings.scalarSection.managedByTheEnvironment}</Badge>{' '}
                  {rich(strings.scalarSection.pinnedByEnvironmentvariable, {
                    environmentvariable: <code>{spec.environment_variable}</code>,
                  })}
                </p>
              ) : null}
            </Field>
          );
        })}
      </div>

      <div className="mt-6 flex justify-end">
        <Button
          type="submit"
          variant="primary"
          loading={saving}
          disabled={Object.keys(draft).length === 0}
        >
          {strings.common.save}
        </Button>
      </div>
    </form>
  );
}
