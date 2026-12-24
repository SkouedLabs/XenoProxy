# Configuration

[Documentation](README.md) · [Getting started](install.md) · [Deployment](deployment.md)

XenoProxy is configured from two places, and which one owns a setting is deliberate.

**Environment variables** carry what must be settled before the application can run, or
what an operator must be able to change without signing in: the database, the secrets, the
session policy, the two-factor requirement.

**The interface** carries what an administrator tunes while the service runs: plugin
credentials, timeouts and cache windows, the outbound proxy, the identity providers, the
assistant, mail and notifications. These are stored in the database, encrypted where they
are secrets.

A setting defined in the environment wins and is shown read-only in the interface, marked
as managed by the environment. That is how you recover from a configuration that locks you
out — see [two-factor authentication](users-and-rights.md#two-factor-authentication).

**Plugin API keys are never environment variables.** They are entered in the interface
and sealed; see [Security](security.md#credentials).

## Common variables

| Variable | Default | Description |
|---|---|---|
| `BACKEND_ENVIRONMENT` | `production` | `development` enables the OpenAPI UI |
| `BACKEND_PUBLIC_URL` | `http://localhost:8099` | Public URL, used to build the OIDC redirect |
| `XENOPROXY_VERSION` | `latest` | Version of the images to run, read by `docker-compose.yml` |
| `XENOPROXY_BIND` | `127.0.0.1` | Address the bundled proxy listens on, read by `docker-compose.yml` |
| `BACKEND_TRUSTED_PROXY_COUNT` | `1` | Proxy hops trusted for the client address |
| `BACKEND_PROXY_AUTH_ENABLED` | `false` | Accept an identity delegated by the proxy |
| `BACKEND_OIDC_ENABLED` | `false` | Enable the OIDC code flow with PKCE |
| `BACKEND_ANALYZER_MAX_CONCURRENCY` | `8` | Analyzers running at once per job |
| `BACKEND_REQUIRE_MFA_FOR_ADMINS` | `true` | Two-factor for administrators |
| `BACKEND_REQUIRE_MFA_FOR_ALL` | `false` | Two-factor for every local account |
| `BACKEND_ALLOW_PRIVATE_TARGETS` | `false` | Allow scanning loopback and RFC1918 observables (admin-configured SSO, LDAPS and connectors are not affected) |
| `BACKEND_OUTBOUND_PROXY_URL` | — | Egress proxy for every provider call |
| `BACKEND_CUSTOM_CA_FILE` | — | Internal certificate authority bundle, for providers, single sign-on, the directory and mail, until **Settings › Network** names one |

## Identity

| Variable | Default | Description |
|---|---|---|
| `XENOPROXY_ADMIN_USERNAME` | `admin` | First administrator, passed to the API as `BACKEND_BOOTSTRAP_ADMIN_USERNAME` |
| `XENOPROXY_ADMIN_PASSWORD` | generated | First administrator's password; generated into the secrets volume when unset. Passed as `BACKEND_BOOTSTRAP_ADMIN_PASSWORD` |
| `BACKEND_BOOTSTRAP_ADMIN_PASSWORD_FILE` | `/run/secrets/admin_password` | Production alternative: read it from the secrets provider |
| `BACKEND_PROXY_AUTH_USER_HEADER` | `X-Remote-User` | Header carrying the delegated user |
| `BACKEND_PROXY_AUTH_EMAIL_HEADER` | `X-Remote-Email` | Header carrying the delegated email |
| `BACKEND_PROXY_AUTH_GROUPS_HEADER` | `X-Remote-Groups` | Header carrying the delegated groups |
| `BACKEND_OIDC_ISSUER` | — | Provider issuer URL |
| `BACKEND_OIDC_CLIENT_ID` | — | Client identifier |
| `BACKEND_OIDC_CLIENT_SECRET_FILE` | — | Client secret file |
| `BACKEND_OIDC_SCOPES` | `openid profile email` | Requested scopes |
| `BACKEND_OIDC_ADMIN_GROUP` | `xenoproxy-admins` | Group mapped to the admin role |
| `BACKEND_OIDC_AUTO_PROVISION` | `true` | Create an account at the first single sign-on; `false` admits existing accounts only |
| `BACKEND_LDAP_ENABLED` | `false` | Allow sign-in with a directory account |
| `BACKEND_LDAP_LABEL` | `Company directory` | Name of the directory |
| `BACKEND_LDAP_SERVER_URL` | — | `ldaps://` address, or `ldap://` with StartTLS |
| `BACKEND_LDAP_START_TLS` | `false` | Upgrade an `ldap://` connection; needs `BACKEND_LDAP_SERVER_URL` |
| `BACKEND_LDAP_TIMEOUT` | `10` | Seconds to wait for the directory, 1 to 120 |
| `BACKEND_LDAP_BIND_DN` | — | Service account that searches the directory |
| `BACKEND_LDAP_BIND_PASSWORD_FILE` | — | File holding the service account's password |
| `BACKEND_LDAP_USER_BASE_DN` | — | Where accounts are searched |
| `BACKEND_LDAP_USER_FILTER` | `(&(objectClass=person)(uid={username}))` | Filter that finds one account |
| `BACKEND_LDAP_USERNAME_ATTR` | `uid` | Attribute holding the username |
| `BACKEND_LDAP_DISPLAY_NAME_ATTR` | `cn` | Attribute holding the display name |
| `BACKEND_LDAP_EMAIL_ATTR` | `mail` | Attribute holding the email |
| `BACKEND_LDAP_GROUP_MODE` | `memberof` | Group lookup: `memberof`, `search` or `none` |
| `BACKEND_LDAP_GROUP_BASE_DN` | — | Where groups are searched, in `search` mode |
| `BACKEND_LDAP_GROUP_FILTER` | `(&(objectClass=groupOfNames)(member={user_dn}))` | Filter that finds the account's groups |
| `BACKEND_LDAP_GROUP_NAME_ATTR` | `cn` | Attribute holding the group name |
| `BACKEND_LDAP_ADMIN_GROUP` | — | Group mapped to the admin role |
| `BACKEND_LDAP_AUTO_PROVISION` | `true` | Create an account at the first directory sign-in; `false` admits existing accounts only |

The `BACKEND_LDAP_*` variables are the fields of **Settings › LDAP**. One that is set here wins
and is read-only there.

An invalid value in any variable stops the start, with a message that names the variable.

## Sessions and secrets

| Variable | Default | Description |
|---|---|---|
| `BACKEND_SECRET_KEY_FILE` | `/run/secrets/secret_key` | Signs cookies and sign-on state |
| `BACKEND_MASTER_KEY_FILE` | `/run/secrets/master_key` | Wraps every plugin credential |
| `BACKEND_SESSION_IDLE_MINUTES` | `60` | Idle session expiry |
| `BACKEND_SESSION_ABSOLUTE_HOURS` | `8` | Absolute session expiry |

The master key is what makes a stored credential readable. Losing it does not break the
database, but every sealed credential becomes unreadable and has to be entered again. Back
it up [separately from the database](operations.md#backups).

## Analyzers and plugins

| Variable | Default | Description |
|---|---|---|
| `BACKEND_PLUGINS_ENABLED` | `true` | `false` forbids every added plugin; the built-in ones stay |
| `BACKEND_PLUGINS_UPLOAD_ENABLED` | `true` | `false` forbids installing a plugin from the interface |
| `BACKEND_YARA_PULL_ENABLED` | `true` | Lets an administrator download public YARA rulesets |
| `BACKEND_HIBP_PASSWORDS_ENABLED` | `false` | Breached password check. Sends the first 5 characters of a SHA-1 hash to `api.pwnedpasswords.com` |
| `XENOPROXY_CAPTURES` | `false` | Page captures, passed as `BACKEND_CAPTURE_ENABLED`. Needs the screenshot service |

## Infrastructure

`docker-compose.yml` fixes these values, except the log level: they connect the containers
to each other, and setting them in `.env` changes nothing. They matter for a backend run
without the compose file.

| Variable | Default | Description |
|---|---|---|
| `BACKEND_DB_HOST` | `database` | Database host |
| `BACKEND_DB_PORT` | `5432` | Database port |
| `BACKEND_DB_NAME` | `xenoproxy` | Database name |
| `BACKEND_DB_USER` | `xenoproxy_runtime` | Database account. The `migrate` service uses `xenoproxy_app`, which owns the schema |
| `BACKEND_DB_PASSWORD_FILE` | `/run/secrets/db_runtime_password` | Database password file |
| `BACKEND_DB_SSL_CA_FILE` | `/run/secrets/db_ca.crt` | Certificate authority of the database. Set, the connection uses TLS and verifies the server |
| `BACKEND_DB_RUNTIME_USER` | `xenoproxy_runtime` | Restricted role the `migrate` command creates. Leave empty to manage database roles yourself |
| `BACKEND_DB_RUNTIME_PASSWORD_FILE` | `/run/secrets/db_runtime_password` | Password file of that role |
| `BACKEND_REDIS_HOST` | `queue` | Queue host |
| `BACKEND_REDIS_PORT` | `6379` | Queue port |
| `BACKEND_REDIS_DB` | `0` | Queue database number |
| `BACKEND_REDIS_PASSWORD_FILE` | `/run/secrets/redis_password` | Queue password file |
| `BACKEND_LOG_LEVEL` | `INFO` | Structured JSON log level |
| `BACKEND_DOCS_ENABLED` | `true` | OpenAPI UI, ignored in production |
| `BACKEND_CAPTURE_SERVICE_URL` | `http://screenshot:8080` | Screenshot service the worker calls |
| `BACKEND_CAPTURE_TOKEN_FILE` | `/run/secrets/capture_token` | Secret shared with that service |
| `BACKEND_PLUGINS_DIR` | `/app/plugins` | Added plugins |
| `BACKEND_UPLOADS_DIR` | `/app/uploads` | Submitted samples |
| `BACKEND_YARA_RULES_DIR` | `/app/yara_rules` | YARA rulesets |
| `BACKEND_SCORE_LISTS_DIR` | `/app/score_lists` | Xeno-Score reference lists |
| `BACKEND_CRYPTO_INTEL_DIR` | `/app/crypto_intel` | Sanctions lists for crypto addresses |

For local runs only, each secret file has a plain variant: `BACKEND_DB_PASSWORD`,
`BACKEND_DB_RUNTIME_PASSWORD`, `BACKEND_REDIS_PASSWORD`, `BACKEND_SECRET_KEY`,
`BACKEND_MASTER_KEY`, `BACKEND_OIDC_CLIENT_SECRET`,
`BACKEND_LDAP_BIND_PASSWORD` and `BACKEND_CAPTURE_TOKEN`.

## Limits

| Variable | Default | Description |
|---|---|---|
| `BACKEND_ANALYZER_DEFAULT_TIMEOUT_SECONDS` | `60` | Default provider timeout |
| `BACKEND_MAX_BODY_BYTES` | `2097152` | Maximum request body |
| `BACKEND_MAX_UPLOAD_BYTES` | `20971520` | Maximum upload (20 MiB). The bundled proxy stops at 22 MiB: raise `client_max_body_size` in `deploy/nginx/nginx.conf` to go beyond |
| `BACKEND_CORS_ORIGINS` | — | Extra browser origins, comma separated |

Every variable is listed with a comment in `.env.example`, so a headless deployment never
needs the interface.

## Settings held in the interface

Under **Settings**, each section is validated as a whole and offers a connection test
before it is saved:

| Section | What it holds |
|---|---|
| Network | Outbound proxy, no-proxy list, internal certificate authority bundle |
| Assistant | Inference server, model, parameters, system prompt, agent mode |
| OIDC | Issuer, client, scopes, group mapping, auto-provisioning |
| LDAP | Server, bind, base DN, user and group filters, group mapping, auto-provisioning |
| SMTP | Server, credentials, sender, TLS |
| Notifications | What is sent, to whom, through which channel |
| MCP | Whether each MCP server answers, its allow-list and read-only mode |

A notification goes out when a job finishes at or above the chosen verdict: a signed
webhook, an e-mail, or both, up to the hourly limit. A stopped job sends nothing, and
the observable of a TLP:RED job is withheld. A channel that is down is logged as
`notification_failed` and does not affect the job.

### Retention

The worker applies these limits once a day, at 03:17 UTC, and audits what it removed.
`0` switches the first three off.

| What | Kept for |
|---|---|
| Finished jobs, with their reports and captures, and samples nothing refers to | **Delete jobs older than (days)**, off by default |
| Assistant conversations | **Retention** in the Assistant section, 30 days by default |
| Accounts nobody used | Disabled, not deleted, after **Disable an account unused for (days)**, off by default. The last administrator and the accounts of an authenticating proxy are never disabled |
| Expired or ended sessions | Until the next run |
| Expired API keys | 30 days after they expire |
| Audit entries | For ever: the chain is append-only |

The stored file of a removed sample is deleted by the API, which looks for files no job
refers to a minute after it starts, then daily.

A configuration export is available, and carries no credential — useful to move an
instance's shape to another one without moving its secrets.
