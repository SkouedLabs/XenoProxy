# Security

[Documentation](README.md) · [Threat model](threat-model.md) · [Deployment](deployment.md)

What the product does, and what is left to you.

## Credentials

Plugin API keys are sealed with AES-256-GCM envelope encryption: a per-record data key,
itself wrapped by a master key that lives outside the database. Only the last four
characters are ever returned, so an administrator can tell which key is configured without
the value leaving the backend.

A key never reaches the browser, the logs, or an API error body. Plugins receive it from a
vault accessor, not from the request.

The master key is the one thing that must be backed up separately from the database. With
the database alone, the stored credentials cannot be read back.

## Egress

Every outbound call goes through one HTTP client. After DNS resolution — not before, which
is what makes it resistant to rebinding — it refuses loopback, RFC1918, shared
(100.64.0.0/10) and other non-routable destinations unless `BACKEND_ALLOW_PRIVATE_TARGETS` is set for a deliberate
internal analyzer. Redirects are refused unless a plugin opts in, and each hop is
re-validated.

`BACKEND_ALLOW_PRIVATE_TARGETS` governs the observables analysts submit. Destinations an
administrator configures — the OIDC provider, the directory, connectors, webhooks and the
assistant's inference server — may be internal, and link-local and cloud-metadata addresses
stay refused for them, in any spelling (IPv4 inside IPv6 included).

The same validation applies to the observables a pivot derives, so a pivot cannot be used
to reach an internal address through a crafted DNS record.

Certificate verification cannot be turned off. There is no setting for it: an internal
authority is injected instead, as a bundle held in memory and never written to disk.

## Authorization

Deny by default. Every route declares the permission it requires, and a test fails the
build when one does not — including the MCP routes, which are token-gated and covered by
two compensating tests proving they reject an unauthenticated call.

Object-level checks live in the repository layer, so an identifier belonging to someone
else returns 404 rather than 403.

An API key carries scopes, chosen when it is created and never wider than its owner's role. A key
created without any gets the everyday analyst scopes, even when an administrator creates it. A key
expires within a year and can neither create another key nor change the password or second factor of
its account.

## Sessions and sign-in

Argon2id passwords with a bundled breached-password list. Host-prefixed `HttpOnly`,
`Secure`, `SameSite=Lax` cookies, a CSRF header and an origin check. Session identifiers
rotate at sign-in. Changing a password ends every session of the account and opens a new one; a role
change ends them; an administrator's reset ends them and revokes the API keys as well. Until the
initial password is changed and a required second factor is enrolled, nothing else is served. Rate limits on sign-in, two-factor
verification and submission, per address and per account: after five failures an account waits
between attempts, up to one minute for a password and fifteen for a code, and a sign-in challenge
dies after five wrong codes. Two-factor is required for administrators by default.

Changing a role, creating an administrator, deleting an account and exporting the settings ask
for the password again (or a code, for an account that signs in elsewhere). The answer covers five
minutes of that session only. An API key can never do these four things. Everyone can list their
open sessions under **Settings** and end any of them.

An administrator who signs in from an address or a browser absent from their recent sign-ins gets a
"New sign-in" notice: an `auth.new_sign_in` audit entry, a banner in their other sessions for seven
days, and an e-mail when the account has an address and mail is configured. The interface warns two
minutes before a session ends and offers to extend it, up to the absolute limit.

## Integrity

Each audit entry carries a hash of all its columns and of the previous entry, keyed with a key
derived from the master key; a separate row holds a signed copy of the last link.
`GET /api/v1/admin/audit/verify` recomputes the whole chain and reports the first entry that was
changed, removed or added by hand, the last ones included. A refused action is recorded even though
the request itself is rolled back.

Two limits. The entries written before the chain was keyed (`hash_version` 1) are protected from the
first keyed entry on, and `forks` counts the ones that two requests wrote at the same time. And the
database cannot show that both audit tables were put back to an earlier state: every entry is also
logged with its `seq` and `entry_hash`, so keep the logs on another machine and compare.

Writes are idempotent: the same `Idempotency-Key` with the same body returns the stored
response, so a retry cannot duplicate a job. The store is keyed by credential, method and path, the
caller is authenticated before anything is replayed, and an answer that holds a password or a token
is never kept.

## Containment

Every long-running container runs as a numeric non-root user, with a read-only filesystem,
all capabilities dropped, `no-new-privileges`, a pids limit, a memory limit and core dumps
disabled. The proxy, the frontend and the API publish one port each, on `127.0.0.1` unless
`XENOPROXY_BIND` says otherwise for the proxy. The database network is internal and has no
route out. No container mounts the Docker socket.

One container runs as root: `secrets-init`, which has no network, exits within seconds and
keeps three capabilities, because it hands each secret file to the account that reads it.
It is the only one that mounts the full set. Every other service mounts a volume with its own
files, so the database container does not hold the master key that seals its content.

The application connects to PostgreSQL over TLS 1.3 and checks the server certificate. Its
role, `xenoproxy_runtime`, reads and writes rows and nothing more: it cannot change the
schema, cannot update or delete an audit entry, and has a 30-second statement timeout. The
schema belongs to `xenoproxy_app`, which only the one-shot `migrate` service and the backup
command use.

The backend image, which parses untrusted content, carries no shell, compiler or package
manager, and an in-process seccomp filter denies `execve` after startup — so a code-execution
bug in a dependency has nothing to execute. The other images keep a shell, which their
entrypoint, health probe or backup command needs. None of them
has a package manager. The database, queue and proxy are their pinned upstream images with the
system updates published since (`deploy/images`). The
screenshot service cannot deny `execve`, because Chromium starts child processes by design: it
has no database access and no secret but its own token.

## Supply chain

Two audit gates **fail the build** rather than warn: `pip-audit --strict` on the resolved
backend dependency set, and `npm audit --audit-level=high` on the frontend. Base images are
pinned by digest, and the images built here also install the system updates published since. Lockfiles are
committed for npm and for Python, where every package is checked against its hash
(`pip install --require-hashes`); npm install scripts are disabled, and dependency versions are
pinned exactly.

## Scans

| Tool | Version | Target | Result | Date |
|---|---|---|---|---|
| pip-audit | 2.10.1 | backend dependency set | 0 known vulnerabilities | 2026-12-24 |
| npm audit | npm 10.9.4 | frontend dependency set | 0 high or critical, 1 moderate (`postcss-selector-parser`) | 2026-12-24 |
| Trivy image | 0.76.0 | backend, frontend and screenshot images | 0 fixable high or critical | 2026-12-23 |
| Trivy image | 0.76.0 | database, queue and proxy images (`deploy/images`) | 0 high or critical | 2026-12-24 |
| Trivy config | 0.76.0 | Dockerfiles and compose | 0 misconfigurations | 2026-12-24 |
| OpenSCAP | — | base image, CIS profile | Not run yet | — |
| gitleaks | — | tree and history | 3 findings in each, all invented test values | 2026-12-24 |

The commands for the remaining scans are in [Development](development.md#scanning).

## What is left to you

- **TLS towards the browser.** The proxy ships its configuration commented out and ready;
  nothing forces you to enable it. Until you do, keep its port on `127.0.0.1`.
- **The master key.** Backing it up separately is a procedure, not a feature.
- **Who gets the admin role.** An administrator can install a plugin package, point an
  outbound webhook anywhere and load a certificate authority. That is the same trust as
  write access to a configuration file.
- **The providers you enable.** Querying a source tells that source what you are
  investigating. Joe Sandbox Cloud Basic goes further and *publishes* every submission,
  which is why it is capped at TLP:CLEAR.
