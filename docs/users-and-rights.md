# Users, rights and authentication

[Documentation](README.md) · [Security](security.md) · [Administrator guide](help/administrator.md)

## Roles

There are two roles. Permissions are derived from the role and checked per route; code
never tests the role directly, so adding a permission is a change in one table.

| | `analyst` | `admin` |
|---|---|---|
| Run scans, read the history, tag and export | yes | yes |
| Read the plugin catalogue and the playbooks | yes | yes |
| Manage their own API tokens and credentials | yes | yes |
| Configure plugin credentials, timeouts, cache | no | yes |
| Create playbooks, users, groups | no | yes |
| Instance settings, plugin packages, audit | no | yes |

An administrator sees every job. The history is shared inside the organisation by default,
so a team mutualises both the results and the cache.

Authorization denies by default: every route declares the permission it needs, and a test
fails the build if one does not. See [Security](security.md#authorization).

## Local accounts

Created under **Users**, with a password shown once. Passwords are hashed with Argon2id
and checked against a bundled list of common and breached passwords; the policy follows
NIST SP 800-63B — at least 12 characters, no composition rules.

The first administrator must change the generated password at first sign-in. An administrator
can require the same of the accounts they create, reset a password (which always requires a
change, ends the sessions and revokes the API tokens of the account), clear a lost two-factor enrolment, or deactivate the account. The interface refuses to
remove the last administrator.

Changing a role, creating an administrator and deleting an account ask the administrator for
their password again, once per five minutes. An API key cannot do any of them.

## OpenID Connect

The authorization code flow with PKCE, with `state` and `nonce` validated and the ID
token's signature, audience and issuer checked.

Configure it under **Settings › OIDC**, or by environment for a headless deployment — the
variables are in [Configuration](configuration.md#identity). Whatever the source, the same
schema validates it, and the section offers a connection test that performs discovery and
fetches the JWKS before you save.

`BACKEND_PUBLIC_URL` builds the redirect URI, so it must match what the provider expects.

## LDAP and Active Directory

LDAPS or StartTLS with certificate verification, and filter values escaped against LDAP
injection. Configure it under **Settings › LDAP**; the connection test binds and runs a
sample group search, which is the quickest way to find a wrong base DN. An `ldap://` address
is refused without StartTLS.

A successful sign-in creates the account. Switch **Auto provision** off to admit only accounts
that already exist. Every field can also be set with a `BACKEND_LDAP_*` variable, which wins
and makes it read-only here: see [configuration.md](configuration.md).

## Reverse-proxy delegation

When `BACKEND_PROXY_AUTH_ENABLED` is on, a trusted proxy can assert the identity through
headers. The edge proxy clears those headers on every request it forwards, so a client
cannot send them itself; if you add another proxy in front, set
`BACKEND_TRUSTED_PROXY_COUNT` accordingly.

## Groups and mapping

Groups carry external names, so a directory group or an OIDC claim maps onto a XenoProxy
group. A group may grant the admin role. Under **Groups**, a mapping probe shows what a
given set of external names would resolve to, which answers "why is this person not an
admin" without a round trip through the provider.

Accounts without a group join the default group, so a new arrival shares the team's
history immediately.

## Investigations

An investigation (experimental) is private to the person who opened it, whatever its TLP level.
Its owner adds people by user name, or groups; everyone added opens the whole case and, if their
role allows it, edits it. Only the owner shares or deletes it, and a member can leave.
Administrators are no exception: they see their own cases, those shared with them, and those
whose owner's account was deleted, so that no case is lost. To anyone else the case answers `404`.

## Who a provider account is

An account that comes from a provider is recognised by its issuer and subject, not by its
name. When a provider sends a name that already belongs to another account, the sign-in is
refused and the existing account is left untouched. To move somebody from a local account to
single sign-on, delete the local account first. An account of the same provider created
before this rule is bound to its subject at its next sign-in.

## Two-factor authentication

TOTP, with recovery codes hashed and shown once. Replaying the same code inside its window
is refused.

It is **required for administrators by default** (`BACKEND_REQUIRE_MFA_FOR_ADMINS`), and
can be required for every local account (`BACKEND_REQUIRE_MFA_FOR_ALL`). An account that
must enrol is held at an onboarding gate until it does.

Two ways out when an authenticator is lost:

- A recovery code, entered in the same field as the six-digit code.
- `docker compose run --rm api reset-admin`, which clears the enrolment from the host.

A user whose identity comes from a directory is normally covered by that directory's own
second factor, so the requirement applies to local accounts.

## API tokens

Personal tokens let a script or an automation tool act as the analyst who created them, with
exactly that analyst's permissions. A token is at least 32 random bytes, shown once,
stored as a SHA-256 hash with a visible prefix, scoped, expiring and revocable, and its
last use is displayed.

See [REST API and MCP](api.md) for using one.
