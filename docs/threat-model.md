# Threat model

Scope: XenoProxy, a multi-user OSINT orchestration platform for one organisation, deployed on
a single host behind a reverse proxy.

## Data sensitivity

Levels follow the ANSSI scale: 1 not sensitive, 2 significant impact, 3 grave impact, 4 critical or
classified. They are the project's proposal for a typical deployment. **Confirm them for your own.**

| Data | Level | Availability | Integrity | Confidentiality |
|---|---|---|---|---|
| Jobs, reports, investigations, assistant conversations | 2 | Medium | High | High |
| Submitted samples and captures | 2 | Low | Medium | High |
| Accounts: names, e-mail addresses, sign-in addresses | 2 (personal data) | Medium | High | High |
| Provider credentials, master key, sessions, API keys | 2 | High | High | High |
| Audit trail | 2 | Medium | High | Medium |
| Settings, playbooks, rules | 1 | Medium | High | Low |

**Aggregated level: 2.** Together, the jobs show what the team is investigating. If yours cover
cases whose disclosure would cause grave harm (an ongoing incident at a critical operator, legal
proceedings, health data), use level 3: a second factor for every user
(`BACKEND_REQUIRE_MFA_FOR_ALL=true`), an offline backup and a full risk analysis. Level 4 data must
not be put in XenoProxy.

**Homologation level: intermediate**, for an important service on a controlled network (low
exposure). Published on the Internet, public submission included, the same service becomes
**reinforced**, which requires a full risk analysis (EBIOS RM) beyond this page. Intermediate already
requires a filled-in [continuity plan](continuity.md).

## Assets

| Asset | Why it matters |
|---|---|
| Analyzer API credentials (Shodan, Censys, VirusTotal, Onyphe, Joe Sandbox…) | Paid quotas; a leak is a direct financial and attribution loss |
| Master key | Unwraps every stored credential |
| Job history | Shows what the team is investigating, which is sensitive by itself |
| Analyst identities and sessions | Impersonation would grant scan and export rights |
| Audit trail | Evidence; must stay provably unaltered |
| Submitted samples | May be confidential, and may be live malware |
| Plugins volume | Holds code the backend executes; writing to it is equivalent to code execution |
| API quotas | A denial of quota stops the team from working |

## Trust boundaries

1. Browser to reverse proxy (TLS, public).
2. Reverse proxy to API (the proxy injects the client address and, when enabled, the delegated identity).
3. API to worker through the queue (job identifiers only).
4. Worker to external OSINT providers (outbound, untrusted answers).
5. Backend to database and queue (internal network, no route off the host).
6. Administrator to the plugins volume: an installed plugin is code the backend runs.
7. Analyst to the file parsers: an uploaded sample is hostile by assumption.
8. Worker to the screenshot service, which opens hostile pages in a browser.
9. API to the model server: job content goes out, untrusted text comes back.
10. Automation or an agent to the MCP endpoints, with a personal API token.
11. Anonymous visitor to public submission, when an administrator enables it.

## Actors

- **Analyst**: authenticated, may run scans, read the shared history and export reports.
- **Administrator**: additionally configures credentials, analyzers, playbooks and users.
- **Automation**: a script or automation workflow holding a personal API token, with that user's rights.
- **Anonymous visitor**: only with public submission enabled, limited to that form and its result.
- **External provider**: returns data XenoProxy parses; trusted to answer, never trusted in content.
- **Attacker**: unauthenticated on the network, or an analyst trying to exceed their rights.

## Risks and controls (STRIDE)

| # | Threat | STRIDE | Control |
|---|---|---|---|
| 1 | Credential stolen from the database | Information disclosure | AES-256-GCM envelope encryption, per-record data key wrapped by a master key held outside the database; only the last four characters are ever returned |
| 2 | Credential leaked through logs or an error | Information disclosure | Key-name redaction in the structured logger, a filter that scrubs credentials from URLs logged by libraries, generic API errors carrying only a request identifier |
| 3 | Credential leaked to the browser | Information disclosure | The vault is write-only over the API; no endpoint returns a plaintext credential |
| 4 | An analyzer URL is pointed at the internal network | Information disclosure, elevation | Every outbound call goes through one client that rejects loopback, link-local, RFC1918 and cloud-metadata destinations after DNS resolution; redirects are refused unless an analyzer opts in, and each hop is re-validated |
| 5 | Observable used to inject into a log, an export or a query | Tampering | Typed classification before execution, control characters refused, parameterised SQL only, spreadsheet formula characters neutralised in exports |
| 6 | Cross-site request from another origin | Spoofing | `SameSite=Lax` host-prefixed cookie, required `X-Requested-With` header, `Origin` and `Sec-Fetch-Site` checks; bearer-token calls carry no cookie |
| 7 | Analyst reads or changes what their role forbids | Elevation of privilege | Deny by default: each route declares a permission, and a test fails the build when one does not |
| 8 | Brute force against sign-in | Spoofing | Argon2id, identical answer and comparable timing for an unknown user, per-address rate limits at the proxy and in the API |
| 9 | Stolen bootstrap password | Spoofing | Single-use by design: the account is created with a forced password change, so the value in the compose file stops working at first sign-in. There is no default value: it is generated at first start, or chosen by the operator, and nothing else is served until it is changed and a second factor is enrolled |
| 10 | A duplicate submission spends a quota twice | Denial of quota | Idempotency key per user action, replayed response on retry, and the report cache |
| 11 | One provider failing takes the job down | Denial of service | Each analyzer runs isolated in its own session and transaction; a failure, timeout or HTTP 429 degrades the job to partial |
| 12 | Audit records altered to hide an action | Repudiation | Append-only table with each row chained to the previous hash, verified on demand from the admin interface |
| 13 | Code execution in a dependency spawns a process | Elevation of privilege | No shell, compiler or package manager in the runtime image; an in-process guard refuses process creation; a seccomp filter denies `execve` where libseccomp is present |
| 14 | Container escape | Elevation of privilege | Rootless numeric users, read-only filesystems, all capabilities dropped, `no-new-privileges`, memory and pid limits, no socket mounted |
| 15 | Compromised dependency enters the build | Tampering | Pinned versions, install scripts disabled, `npm audit` and `pip-audit` gates that fail the build, image and configuration scanning |
| 16 | Hostile plugin archive writes outside its folder | Tampering, elevation | Archive validated before extraction: path traversal, absolute paths and symbolic links refused, file types restricted to source and text, entry count, size and compression ratio capped, and the resolved path re-checked against the staging folder at write time |
| 17 | Plugin shadows a built-in analyzer to intercept credentials | Spoofing | A plugin may not register a name already held by a built-in analyzer |
| 18 | Plugin code abuses backend privileges | Elevation of privilege | Accepted and documented: a plugin is trusted code, like an installed package. Restricted to the `plugins:manage` permission, audited with the archive digest, disableable by configuration, and still bound by the container: no shell, read-only filesystem, dropped capabilities, and the in-process guard that refuses process creation |
| 19 | A sample exploits a parser or exhausts the host | Elevation, denial of service | Samples are read, never run; size, entry count, nesting and compression ratio are capped; the parsers run in the container of risk 14, with no shell to start |
| 20 | A confidential sample or observable leaves the instance | Information disclosure | Only hashes are sent by default; sending the file is an administrator setting; the TLP level of the job blocks each destination it does not allow |
| 21 | A hostile page takes over the capture browser | Elevation of privilege | Separate container on its own internal network, with no database access and no secret but its own token |
| 22 | Text in a report steers the model | Tampering, information disclosure | The model has the rights of the user asking and no more, its output is rendered without raw HTML, and its opinion never changes the verdict; TLP:RED reaches a private model address only |
| 23 | A stolen API token is used through the API or MCP | Spoofing | Scoped, expiring within a year, revocable, stored hashed; it can neither create a key nor do the actions that ask for the password again |
| 24 | An account is taken over with a stolen password | Spoofing | Second factor required for administrators by default, growing delays after five failures, notice of a new sign-in |
| 25 | An analyst, or an administrator out of curiosity, opens a case that is not theirs | Information disclosure | Every case operation checks owner, members and groups on the server and answers `404`; administrators get no exception while the owner's account exists; sharing and report exports are audited |
| 26 | Text collected from a hostile site runs in an exported case report | Tampering | Every value is escaped; the file holds no script and forbids scripts by its own policy |

## External dependencies

| Dependency | Used for | When it is down |
|---|---|---|
| Analysis sources | Reports | That report fails, the job ends as partially failed |
| Public pivot sources: crt.sh, Cert Spotter, urlscan.io, HackerTarget, Mnemonic, Shodan | Investigation pivots | That scan fails with its reason, the graph is untouched |
| OIDC provider, LDAP directory (optional) | Sign-in | Local accounts still work |
| Mail server, webhooks (optional) | Notifications | Logged, no effect on the job |
| OpenCTI, MISP (optional) | Exports | That export fails, no effect on the verdict |
| Model server (optional) | Assistant, AI assessment | Those functions stop, no effect on the verdict |

## Accepted for this version

- A second factor is required for administrators only, unless
  `BACKEND_REQUIRE_MFA_FOR_ALL` is set. An Internet-exposed deployment should set it.
- Rate limiting is per API process and in memory. With several API replicas the
  effective limit is multiplied; the proxy limits remain global.
- Submitted samples are stored unencrypted in the `uploads` volume. Encrypt the disk.
- `secrets-init` runs as root for a few seconds, without network, to hand each secret
  to the account that reads it.
- The screenshot container may create processes, which Chromium needs, and the database,
  queue, proxy and frontend images keep a shell.

## Review triggers

Update this document when a new trust boundary appears: a second deployment host,
a new way to submit data, or an analyzer that reaches an internal service. Review the
sensitivity levels when the kind of cases handled changes.
