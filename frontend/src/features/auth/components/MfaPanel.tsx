/**
 * Enrolling, replacing and turning off an authenticator.
 *
 * The secret is shown once, as text and as an `otpauth://` link. No QR code:
 * drawing one needs a library, and the application bundles everything it
 * serves, so a dependency added for a convenience is a dependency to audit and
 * to keep patched. Every authenticator accepts a typed secret, and the link
 * works on the device that is already holding the page.
 *
 * The recovery codes are shown once too, for the same reason the secret is:
 * they are stored hashed and cannot be displayed again.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, ShieldCheck, ShieldOff } from 'lucide-react';
import { useState } from 'react';

import { useAuth } from '@/app/auth-context';
import { Badge, Button, Card, Field, Input, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError, api } from '@/lib/api-client';
import { formatDateTime } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import type { MfaEnrolment, MfaStatus } from '@/lib/types';

export function MfaPanel() {
  const queryClient = useQueryClient();
  const toast = useToast();
  const { refresh } = useAuth();

  const [enrolment, setEnrolment] = useState<MfaEnrolment | null>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [disablePassword, setDisablePassword] = useState('');
  const [disableCode, setDisableCode] = useState('');

  const statusQuery = useQuery({
    queryKey: ['auth', 'mfa'],
    queryFn: () => api.get<MfaStatus>('/auth/mfa'),
  });

  function reportError(title: string) {
    return (error: unknown) =>
      toast.error(
        title,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
  }

  async function settled() {
    await queryClient.invalidateQueries({ queryKey: ['auth', 'mfa'] });
    await refresh();
  }

  const beginMutation = useMutation({
    mutationFn: () => api.post<MfaEnrolment>('/auth/mfa/enrol'),
    onSuccess: (result) => {
      setEnrolment(result);
      setCode('');
    },
    onError: reportError(strings.mfaPanel.enrolmentCouldNotBeStarted),
  });

  const confirmMutation = useMutation({
    mutationFn: () => api.post<{ codes: string[] }>('/auth/mfa/confirm', { code: code.trim() }),
    onSuccess: async (result) => {
      setEnrolment(null);
      setCode('');
      setCodes(result.codes);
      toast.success(strings.mfaPanel.twoFactorAuthenticationIsOn);
      // The account is refreshed once the codes are saved: during the first
      // sign-in that refresh leaves this screen, and the codes with it.
      await queryClient.invalidateQueries({ queryKey: ['auth', 'mfa'] });
    },
    onError: (error) => {
      setCode('');
      reportError(strings.mfaPanel.theCodeWasRefused)(error);
    },
  });

  const regenerateMutation = useMutation({
    mutationFn: () => api.post<{ codes: string[] }>('/auth/mfa/recovery-codes'),
    onSuccess: async (result) => {
      setCodes(result.codes);
      toast.success(
        strings.mfaPanel.newRecoveryCodesIssued,
        strings.mfaPanel.thePreviousOnesNoLongerWork,
      );
      await settled();
    },
    onError: reportError(strings.mfaPanel.theCodesCouldNotBeReplaced),
  });

  const disableMutation = useMutation({
    mutationFn: () =>
      api.post<{ message: string }>('/auth/mfa/disable', {
        password: disablePassword,
        code: disableCode.trim(),
      }),
    onSuccess: async () => {
      setDisablePassword('');
      setDisableCode('');
      toast.success(strings.mfaPanel.twoFactorAuthenticationIsOff);
      await settled();
    },
    onError: reportError(strings.mfaPanel.twoFactorCouldNotBeTurnedOff),
  });

  function copy(text: string, what: string) {
    void navigator.clipboard
      .writeText(text)
      .then(() => toast.success(fill(strings.mfaPanel.whatCopied, { what })))
      .catch(() =>
        toast.error(
          fill(strings.mfaPanel.whatCouldNotBeCopied, { what }),
          strings.mfaPanel.selectItAndCopyItByHand,
        ),
      );
  }

  if (statusQuery.isLoading) {
    return (
      <Card title={strings.mfaPanel.twoFactorAuthentication} className="mb-4">
        <Skeleton className="h-24" />
      </Card>
    );
  }

  const status = statusQuery.data;

  return (
    <Card
      title={strings.mfaPanel.twoFactorAuthentication}
      description={strings.mfaPanel.aCodeFromAnAuthenticatorApplication}
      className="mb-4"
      actions={
        status?.enabled ? (
          <Badge tone="success">
            <ShieldCheck className="h-3 w-3" aria-hidden />
            {strings.common.on}
          </Badge>
        ) : status?.required ? (
          <Badge tone="warning">{strings.mfaPanel.required}</Badge>
        ) : (
          <Badge tone="neutral">
            <ShieldOff className="h-3 w-3" aria-hidden />
            {strings.mfaPanel.off}
          </Badge>
        )
      }
    >
      {status?.required && !status.enabled ? (
        <p className="mb-4 rounded-lg border border-warning-border bg-warning-soft p-3 text-sm">
          {fill(strings.mfaPanel.requirementreasonEnrolAn, {
            requirementreason:
              status.requirement_reason ?? strings.mfaPanel.thisInstanceRequiresTwoFactor,
          })}
        </p>
      ) : null}

      {codes ? (
        <div className="mb-4 rounded-lg border border-warning-border bg-warning-soft p-3">
          <p className="text-sm font-medium">{strings.mfaPanel.yourRecoveryCodes}</p>
          <p className="mt-1 text-xs text-muted">
            {strings.mfaPanel.eachWorksOnceInPlaceOfACodeFromThe}
          </p>
          <ul className="mt-2 grid gap-1 font-mono text-xs sm:grid-cols-2">
            {codes.map((entry) => (
              <li key={entry}>{entry}</li>
            ))}
          </ul>
          <div className="mt-3 flex gap-2">
            <Button
              onClick={() => copy(codes.join('\n'), strings.mfaPanel.recoveryCodes)}
              icon={<Copy className="h-4 w-4" aria-hidden />}
            >
              {strings.common.copy}
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                setCodes(null);
                void refresh();
              }}
              icon={<Check className="h-4 w-4" aria-hidden />}
            >
              {strings.mfaPanel.iSavedThem}
            </Button>
          </div>
        </div>
      ) : null}

      {enrolment ? (
        <div className="rounded-lg border border-border p-3">
          <p className="text-sm font-medium">{strings.mfaPanel.addThisSecretToYourAuthenticator}</p>
          <p className="mt-1 break-all font-mono text-sm">{enrolment.secret}</p>
          <div className="mt-2 flex flex-wrap gap-2">
            <Button
              onClick={() => copy(enrolment.secret, strings.mfaPanel.secret)}
              icon={<Copy className="h-4 w-4" aria-hidden />}
            >
              {strings.mfaPanel.copyTheSecret}
            </Button>
            <a
              href={enrolment.otpauth_uri}
              className="rounded-lg border border-border px-3 py-1.5 text-sm hover:bg-surface-sunken"
            >
              {strings.mfaPanel.openInAnAuthenticatorOnThisDevice}
            </a>
          </div>

          <div className="mt-4">
            <Field
              label={strings.mfaPanel.thenEnterTheCodeItShows}
              htmlFor="mfa-enrol-code"
              required
            >
              <Input
                id="mfa-enrol-code"
                autoComplete="one-time-code"
                inputMode="numeric"
                maxLength={16}
                className="font-mono tracking-widest"
                value={code}
                onChange={(event) => setCode(event.target.value)}
              />
            </Field>
          </div>
          <div className="flex gap-2">
            <Button
              variant="primary"
              loading={confirmMutation.isPending}
              disabled={code.trim().length < 6}
              onClick={() => confirmMutation.mutate()}
            >
              {strings.mfaPanel.confirm}
            </Button>
            <Button onClick={() => setEnrolment(null)}>{strings.common.cancel}</Button>
          </div>
        </div>
      ) : status?.enabled ? (
        <>
          <p className="text-sm text-muted">
            {fill(strings.mfaPanel.enrolledConfirmedat, {
              confirmedat: formatDateTime(status.confirmed_at),
              recoverycodesremaining: status.recovery_codes_remaining,
            })}
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button
              loading={regenerateMutation.isPending}
              onClick={() => {
                if (window.confirm(strings.mfaPanel.replaceYourRecoveryCodesTheCurrent)) {
                  regenerateMutation.mutate();
                }
              }}
            >
              {strings.mfaPanel.replaceTheRecoveryCodes}
            </Button>
          </div>

          {status.required ? (
            <p className="mt-4 text-xs text-muted">
              {strings.mfaPanel.twoFactorIsRequiredForYourAccountOn}
            </p>
          ) : (
            <details className="mt-4">
              <summary className="cursor-pointer text-xs text-muted">
                {strings.mfaPanel.turnTwoFactorOff}
              </summary>
              <p className="mt-2 text-xs text-muted">
                {strings.mfaPanel.bothYourPasswordAndACurrentCodeAre}
              </p>
              <Field label={strings.common.password} htmlFor="mfa-off-password" required>
                <Input
                  id="mfa-off-password"
                  type="password"
                  autoComplete="current-password"
                  value={disablePassword}
                  onChange={(event) => setDisablePassword(event.target.value)}
                />
              </Field>
              <Field label={strings.mfaPanel.authenticationCode} htmlFor="mfa-off-code" required>
                <Input
                  id="mfa-off-code"
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  maxLength={16}
                  className="font-mono tracking-widest"
                  value={disableCode}
                  onChange={(event) => setDisableCode(event.target.value)}
                />
              </Field>
              <Button
                variant="danger"
                loading={disableMutation.isPending}
                disabled={!disablePassword || disableCode.trim().length < 6}
                onClick={() => disableMutation.mutate()}
              >
                {strings.mfaPanel.turnItOff}
              </Button>
            </details>
          )}
        </>
      ) : (
        <Button
          variant="primary"
          loading={beginMutation.isPending}
          onClick={() => beginMutation.mutate()}
          icon={<ShieldCheck className="h-4 w-4" aria-hidden />}
        >
          {strings.mfaPanel.enrolAnAuthenticator}
        </Button>
      )}
    </Card>
  );
}
