/**
 * Sign-in page, in two steps.
 *
 * The password step opens a session only when the account has no
 * authenticator. Otherwise it answers a challenge token and no session, and the
 * code from the authenticator is what completes the sign-in. The two steps are
 * one page because they are one action: the password is never asked twice.
 */

import { Database, GitBranch, Radar, ShieldCheck } from 'lucide-react';
import { useState } from 'react';

import { useAuth } from '@/app/auth-context';
import { Button, ErrorBanner, Field, Input } from '@/components/ui';
import { LogoLockup, LogoMark } from '@/components/ui/Logo';
import { ApiError } from '@/lib/api-client';
import { fill, rich, strings } from '@/lib/i18n';

interface Failure {
  message: string;
  requestId: string;
}

function describe(caught: unknown, fallback: string): Failure {
  return {
    message: caught instanceof ApiError ? caught.message : fallback,
    requestId: caught instanceof ApiError ? caught.requestId : '-',
  };
}

// What the product does, in the words an analyst would use. It is on the
// sign-in page because that is the one screen a new team member reads.
const CAPABILITIES = [
  {
    icon: <Radar className="h-4 w-4" aria-hidden />,
    title: strings.loginPage.queriedInParallel,
    body: strings.loginPage.oneObservableQueriedAcrossYour,
  },
  {
    icon: <Database className="h-4 w-4" aria-hidden />,
    title: strings.loginPage.quotaKept,
    body: strings.loginPage.aSharedCacheMeansTheTeamNeverSpends,
  },
  {
    icon: <GitBranch className="h-4 w-4" aria-hidden />,
    title: strings.loginPage.pivotsAndPlaybooks,
    body: strings.loginPage.followABadVerdictToTheHostingAddress,
  },
];

export function LoginPage() {
  const { signIn, completeMfa, methods } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState<Failure | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function onPassword(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const result = await signIn(username, password);
      if (result.mfa_required && result.challenge_token) {
        setChallenge(result.challenge_token);
        // The password is not kept: the second step authenticates with the
        // challenge token, so there is nothing left to hold on to.
        setPassword('');
      }
    } catch (caught) {
      setError(describe(caught, strings.loginPage.signInFailedTryAgain));
    } finally {
      setSubmitting(false);
    }
  }

  async function onCode(event: React.FormEvent) {
    event.preventDefault();
    if (!challenge) return;
    setError(null);
    setSubmitting(true);
    try {
      const result = await completeMfa(challenge, code.trim());
      if (!result.user) {
        setCode('');
        setError({ message: strings.loginPage.theCodeWasAcceptedButNoSessionWas, requestId: '-' });
      }
    } catch (caught) {
      setCode('');
      setError(describe(caught, strings.loginPage.theCodeWasRefusedTryTheNextOne));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid min-h-screen lg:grid-cols-[1.1fr_1fr]">
      {/* The brand panel is hidden on a narrow window: on a phone the form is
          the only thing worth the screen. */}
      <aside className="relative hidden flex-col justify-between overflow-hidden border-r border-border bg-surface p-10 lg:flex">
        <div
          className="pointer-events-none absolute inset-0 opacity-70"
          style={{
            backgroundImage:
              'radial-gradient(700px 420px at 15% 10%, var(--color-primary-soft), transparent 70%), radial-gradient(600px 500px at 90% 90%, var(--color-info-soft), transparent 70%)',
          }}
          aria-hidden
        />
        <div className="relative">
          <LogoLockup size={40} />
          <p className="mt-10 max-w-md text-3xl font-semibold leading-tight">
            {rich(strings.loginPage.theSpanToGlobalThreatIntelligence, {
              span: <span className="text-gradient">{strings.loginPage.secureGateway}</span>,
            })}
          </p>
          <p className="mt-3 max-w-md text-sm text-muted">
            {strings.loginPage.xenoproxyHoldsTheApiKeysRunsThe}
          </p>
        </div>

        <ul className="relative mt-10 space-y-5">
          {CAPABILITIES.map((item) => (
            <li key={item.title} className="flex gap-3.5">
              <span className="mt-0.5 grid h-9 w-9 shrink-0 place-items-center rounded-lg border border-primary-border bg-primary-soft text-primary">
                {item.icon}
              </span>
              <span>
                <span className="block text-sm font-medium">{item.title}</span>
                <span className="mt-0.5 block max-w-sm text-xs leading-relaxed text-muted">
                  {item.body}
                </span>
              </span>
            </li>
          ))}
        </ul>

        <p className="relative text-xs text-faint">
          {strings.loginPage.xenoproxyV010SelfHostedNoTelemetry}
        </p>
      </aside>

      <main className="flex items-center justify-center p-5">
        <div className="w-full max-w-sm">
          <div className="mb-7 flex flex-col items-center gap-2 text-center lg:hidden">
            <LogoLockup size={40} />
            <p className="text-xs text-muted">{strings.loginPage.osintAndThreatIntelligence}</p>
          </div>

          {challenge ? (
            <form onSubmit={onCode} className="card animate-fade-rise p-6">
              <div className="mb-5 flex items-center gap-3">
                <span className="grid h-10 w-10 shrink-0 place-items-center rounded-lg bg-primary-soft text-primary">
                  <ShieldCheck className="h-5 w-5" aria-hidden />
                </span>
                <div>
                  <h1 className="text-lg font-semibold">{strings.loginPage.twoFactorCheck}</h1>
                  <p className="text-xs text-muted">
                    {rich(strings.loginPage.theCodeFromYourAuthenticatorFor, {
                      username: <strong>{username}</strong>,
                    })}
                  </p>
                </div>
              </div>

              <Field
                label={strings.loginPage.authenticationCode}
                htmlFor="mfa-code"
                required
                hint={strings.loginPage.aRecoveryCodeWorksHereTooIfYouNo}
              >
                <Input
                  id="mfa-code"
                  name="code"
                  // `one-time-code` is what makes a phone offer the code it just
                  // received, and a password manager fill it.
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  autoFocus
                  required
                  maxLength={32}
                  className="h-12 text-center font-mono text-lg tracking-[0.35em]"
                  value={code}
                  onChange={(event) => setCode(event.target.value)}
                />
              </Field>

              {error ? (
                <div className="mb-4">
                  <ErrorBanner message={error.message} requestId={error.requestId} />
                </div>
              ) : null}

              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="w-full"
                loading={submitting}
                disabled={code.trim().length < 6}
              >
                {strings.loginPage.verify}
              </Button>
              <Button
                type="button"
                variant="ghost"
                className="mt-2 w-full"
                onClick={() => {
                  setChallenge(null);
                  setCode('');
                  setError(null);
                }}
              >
                {strings.loginPage.startOver}
              </Button>
            </form>
          ) : (
            <form onSubmit={onPassword} className="card p-6">
              <div className="mb-5 flex items-center gap-3 lg:mb-6">
                <LogoMark size={32} className="lg:hidden" />
                <div>
                  <h1 className="text-lg font-semibold">{strings.loginPage.signIn}</h1>
                  <p className="text-xs text-muted">
                    {strings.loginPage.useYourXenoproxyOrDirectoryAccount}
                  </p>
                </div>
              </div>

              <Field label={strings.loginPage.username} htmlFor="username" required>
                <Input
                  id="username"
                  name="username"
                  autoComplete="username"
                  autoFocus
                  required
                  maxLength={128}
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                />
              </Field>
              <Field label={strings.common.password} htmlFor="password" required>
                <Input
                  id="password"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  maxLength={128}
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                />
              </Field>

              {error ? (
                <div className="mb-4">
                  <ErrorBanner message={error.message} requestId={error.requestId} />
                </div>
              ) : null}

              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="w-full"
                loading={submitting}
              >
                {strings.loginPage.signIn}
              </Button>

              {methods?.oidc_enabled ? (
                <>
                  <div className="my-4 flex items-center gap-3">
                    <span className="h-px flex-1 bg-border" aria-hidden />
                    <span className="text-xs text-faint">{strings.loginPage.or}</span>
                    <span className="h-px flex-1 bg-border" aria-hidden />
                  </div>
                  <a
                    href="/api/v1/auth/oidc/start"
                    className="flex h-11 items-center justify-center gap-2 rounded-lg border border-border bg-surface-raised text-sm font-medium shadow-sm transition-colors duration-fast ease-out hover:border-border-strong hover:bg-surface-overlay"
                  >
                    <ShieldCheck className="h-4 w-4 text-primary" aria-hidden />
                    {fill(strings.loginPage.signInWithOidclabel, {
                      oidclabel: methods.oidc_label || strings.loginPage.singleSignOn,
                    })}
                  </a>
                </>
              ) : null}
              {methods?.proxy_enabled ? (
                <p className="mt-3 text-xs text-muted">
                  {strings.loginPage.thisInstanceAlsoAcceptsIdentities}
                </p>
              ) : null}
            </form>
          )}

          {methods?.public_submission ? (
            <a
              href="/public"
              className="mt-4 flex items-center justify-between gap-3 rounded-lg border border-primary-border bg-primary-soft px-3.5 py-2.5 text-sm transition-colors duration-fast ease-out hover:border-primary"
            >
              <span>
                <span className="font-medium text-primary">{strings.loginPage.noAccount}</span>{' '}
                <span className="text-muted">
                  {strings.loginPage.checkAnIpDomainUrlOrHashPublicly}
                </span>
              </span>
              <span className="text-primary" aria-hidden>
                →
              </span>
            </a>
          ) : null}

          <details className="mt-5 text-center">
            <summary className="cursor-pointer text-xs text-faint transition-colors duration-fast ease-out hover:text-muted">
              {strings.loginPage.firstSignInOnANewInstance}
            </summary>
            <p className="mt-2 text-left text-xs leading-relaxed text-muted">
              {rich(strings.loginPage.readTheFirstAdministratorsPassword, {
                code: (
                  <code className="rounded bg-surface-sunken px-1.5 py-0.5 font-mono">
                    docker compose run --rm api admin-password
                  </code>
                ),
                code2: (
                  <code className="rounded bg-surface-sunken px-1.5 py-0.5 font-mono">
                    docker compose run --rm api reset-admin
                  </code>
                ),
              })}
            </p>
          </details>
        </div>
      </main>
    </div>
  );
}
