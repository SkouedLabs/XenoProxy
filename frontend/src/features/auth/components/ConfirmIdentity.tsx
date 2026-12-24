/** Asks for the password or a code before a sensitive action goes through. */

import { useEffect, useRef, useState } from 'react';

import { useAuth } from '@/app/auth-context';
import { Button, ErrorBanner, Input } from '@/components/ui';
import { Dialog } from '@/components/ui/Dialog';
import { api, ApiError, setConfirmationAsker } from '@/lib/api-client';
import { strings } from '@/lib/i18n';

const errorMessage = (error: unknown) =>
  error instanceof ApiError ? error.message : strings.common.unexpectedFailure;

export function ConfirmIdentity() {
  const { user } = useAuth();
  const answer = useRef<((confirmed: boolean) => void) | null>(null);
  const [open, setOpen] = useState(false);
  const [secret, setSecret] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [pending, setPending] = useState(false);

  useEffect(() => {
    let waiting: Promise<boolean> | null = null;
    setConfirmationAsker(() => {
      // Two refused calls at once share one dialog.
      waiting ??= new Promise<boolean>((resolve) => {
        answer.current = (confirmed) => {
          waiting = null;
          resolve(confirmed);
        };
        setSecret('');
        setError(null);
        setOpen(true);
      });
      return waiting;
    });
    return () => {
      setConfirmationAsker(null);
      answer.current?.(false);
    };
  }, []);

  if (!open || !user) return null;

  const usesPassword = user.auth_source === 'local' || user.auth_source === 'ldap';
  const close = (confirmed: boolean) => {
    setOpen(false);
    setSecret('');
    answer.current?.(confirmed);
  };
  const submit = async () => {
    setPending(true);
    setError(null);
    try {
      await api.post(
        '/auth/confirm',
        usesPassword ? { password: secret } : { code: secret.trim() },
      );
      close(true);
    } catch (failure) {
      setError(failure);
    } finally {
      setPending(false);
    }
  };

  return (
    <Dialog title={strings.confirmIdentity.confirmYourIdentity} onClose={() => close(false)}>
      <form
        className="space-y-3"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <p className="text-sm text-muted">
          {strings.confirmIdentity.thisActionIsSensitiveYourAnswer}
        </p>
        {error ? <ErrorBanner message={errorMessage(error)} /> : null}
        <div>
          <label className="field-label" htmlFor="confirm-secret">
            {usesPassword
              ? strings.common.password
              : strings.confirmIdentity.codeFromYourAuthenticator}
          </label>
          <Input
            id="confirm-secret"
            type={usesPassword ? 'password' : 'text'}
            autoComplete={usesPassword ? 'current-password' : 'one-time-code'}
            maxLength={usesPassword ? 128 : 32}
            value={secret}
            autoFocus
            onChange={(event) => setSecret(event.target.value)}
          />
        </div>
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={() => close(false)}>
            {strings.common.cancel}
          </Button>
          <Button type="submit" variant="primary" loading={pending} disabled={!secret.trim()}>
            {strings.confirmIdentity.confirm}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
