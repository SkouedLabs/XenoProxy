# Administering XenoProxy

## First sign-in

The first administrator's password is generated on first boot into the secrets
volume, so no credential is written in `docker-compose.yml` and none travels in
an environment variable that `docker inspect` would show. Read it once with:

```bash
docker compose run --rm api admin-password
```

To choose your own instead, set `XENOPROXY_ADMIN_PASSWORD` in a `.env` file beside
the compose file before the first start; an explicit value wins over the
generated one. In production, point `BACKEND_BOOTSTRAP_ADMIN_PASSWORD_FILE` at
your secrets provider.

Whether that first sign-in also demands a password change is the setting
**Force a password change at first sign-in**, under Admin, Settings, Security.
It is off by default, because the generated password is already private to
whoever can read the secrets volume. Turn it on where passwords are handed out
by a person — it then covers accounts an administrator creates and the
administrator's password reset as well.

### Lost password, or the configured credential is refused

The credential is applied when the account is **created**, never on later boots,
so an existing administrator password is never silently overwritten. If it was
already changed, or you edited the compose value afterwards, the configured
credential will be refused. Reapply it from the host:

```bash
docker compose run --rm api reset-admin
```

It resets the password to the configured value, revokes every open session and
requires a change at the next sign-in. To use a different one, add
`--password-file PATH`, or `--password-stdin` and type it (`docker compose run
--rm api reset-admin --password-stdin`). A password given as an argument is
refused, because every process of the host could read it. The command is deliberately not
exposed over the API: running it requires access to the host, and it is written
to the audit trail.

It also clears the account's two-factor enrolment and its recovery codes, and
revokes every open session, so it recovers an administrator who lost their
authenticator as well as one who lost their password. Where the instance
requires two-factor for administrators, the next sign-in enrols a fresh one.

## Configuring an API key

1. Open **Admin > Plugins & keys** and expand the plugin's **Settings**.
2. Paste the credential and save. It is sealed in the backend vault immediately;
   afterwards only its last four characters are ever displayed. It is never sent
   to the browser, written to a log or included in an API error.
3. Tick **Enabled**. A plugin cannot be enabled while a required credential is
   missing.
4. Press **Probe** to check the provider actually answers. The outcome is kept
   and shown in the list, so an unreachable provider is visible without opening
   every row.

Deleting a required credential disables the plugin. Every change is written to
the audit trail with the administrator's name.

Some credentials are marked **Analysts may override**. An analyst can then store
their own account for that provider under **Settings**, and it applies to their
own jobs only; the shared subscription still covers everyone else and every
other credential.

## Timeouts, cache and options

Each source has its own timeout, cache lifetime and options. The cache lifetime
is what protects a paid quota: with the default of 24 hours, the same observable
queried twice in a day costs one call. Setting it to 0 disables reuse for that
source.

Only an analyzer has a cache lifetime. A connector records that an export
happened, so serving one from cache would claim an export that did not occur,
and a pivot's decision belongs to one parent job; neither is reusable.

Plugins that call an internal service (OpenCTI, MISP) have a base URL option and
an "allow a target on the internal network" switch. Leave that switch off for
anything reachable from the internet. Neither option can be overridden per
analyst: that would make the personal configuration layer a way around the
instance's outbound policy.

## The three plugin types

A plugin declares which phase of a job runs it, and the Admin list states it on
every row:

- an **analyzer** reads the observable and reports on it. These decide the
  verdict;
- a **connector** runs once a verdict exists and publishes the finished job
  somewhere else. **Enabling one allows job data to leave this instance**;
- a **pivot** runs last, derives the next observable from the finished job and
  creates a child job for it. **Enabling one allows a job to create further
  jobs.**

Connectors and pivots are off on a fresh deployment and are never selected
automatically: an analyst who submits a scan without naming anything gets
analyzers only. Both have to be chosen, in the scan form or in a playbook.

### Bounding what pivots can do

Three settings under **Admin > Settings**, section Scanning, bound the fan-out:

- **Maximum pivot depth** — how far a chain may go from the job an analyst
  submitted. This is what makes a pivot loop terminate.
- **Maximum child jobs one job may create** — summed across every pivot of a
  job.
- **Let pivots create child jobs** — turning this off keeps pivots selectable
  but makes them report what they would have done, creating nothing. Use it to
  try a pivot playbook before trusting it.

Each pivot also has its own `max_children`. A derived observable that the
instance's SSRF policy refuses, such as a non-routable address, is recorded and
skipped rather than scanned.

## Playbooks

A playbook is a plugin pipeline scoped to observable types, with one list per
phase: analyzers, then connectors, then pivots. A playbook whose pivot list is
not empty is flagged **Creates child jobs**; one with connectors is flagged
**Exports results**.

Built-in playbooks can be disabled but not deleted, so a known-good baseline
always remains. The two investigation playbooks that include pivots ship
**disabled**: a stock playbook must not create extra jobs until an administrator
has chosen that. No built-in playbook names a connector, for the same reason
applied to data leaving the instance.

## Users and roles

Identities come from local accounts, OIDC, or headers delegated by a trusted
reverse proxy. `analyst` runs scans and exports; `admin` additionally manages
credentials, plugins, playbooks and users. You cannot remove your own
administrator role or disable your own account.

If single sign-on is configured by environment variable, those settings win and
are shown read-only in the interface.

## Adding a plugin package

**Admin, Plugin packages** installs an analyzer, a connector or a pivot without
rebuilding the image, in either of two ways:

- upload a zip holding a `plugin.json` manifest, or
- copy the plugin folder into the plugins volume and press **Rescan the
  volume**:
  `docker compose cp ./my_plugin api:/app/plugins/`

The archive is checked before anything is written: path traversal, absolute
paths, symbolic links, oversized or over-compressed archives and unexpected file
types are refused, and a package cannot take the name of a built-in plugin. The
declared class must also satisfy the rules for its type — an analyzer declares
the observables it reads, a pivot declares the playbook its children run — so a
bad package fails at load with a readable reason instead of inside a job. A
package that fails to load is listed with its error rather than breaking the
service.

A plugin runs inside the backend with its privileges, so treat installing one
like installing a Python package: read the code, and accept plugins only from a
source you trust. The archive digest is recorded in the audit trail. Set
`BACKEND_PLUGINS_UPLOAD_ENABLED=false` to allow only the volume route, or
`BACKEND_PLUGINS_ENABLED=false` to forbid plugins entirely.

Once installed, configure its credentials and enable it in **Plugins & keys**
as for any other plugin. The format is documented in `docs/plugin-example/`,
with a working example.

A new plugin is picked up immediately. Replacing one already loaded needs a
backend restart: `docker compose restart api worker`.

## New sign-in notice

When an administrator account is opened from an address or a browser it has not used recently, its
other sessions show a **New sign-in** banner, and an e-mail is sent if the account has an address and
mail is configured. If it was not you, end that session under **Settings** and change the password.

## Audit

**Admin > Audit** lists every sign-in, credential change, configuration change
and export. Each entry carries the hash of the previous one; **Verify the chain**
recomputes it and names the first altered entry if the trail was tampered with.

## Backups

`python scripts/backup.py` writes an encrypted dump into `./backups`. Create the
key pair once with `--new-key PATH`, and keep that private key off the server:
no backup can be read without it. Plugin
credentials in a restored dump are unreadable without the master key, so back
the master key up separately too. `python scripts/restore_test.py --key PATH`
proves the newest dump can be read back.

## Two-factor authentication

Three things can make it mandatory: **Require two-factor for everyone**,
**Require two-factor for administrators** (on by default), or a group whose
*Require two-factor* flag is set.

An account that owes an enrolment can reach almost nothing, including the
settings page, so those two instance settings can also be pinned by the
deployment:

```
BACKEND_REQUIRE_MFA_FOR_ADMINS=false
```

in a `.env` beside the compose file, or in the compose file itself. A pinned
setting is shown read-only in the interface with a *Managed by the environment*
badge, and the endpoint refuses a change to it as well.

Enrolment happens in **My access**: the secret is shown once, as text and as an
`otpauth://` link, with ten recovery codes that each work once. Turning
two-factor off needs both the password and a current code, so losing either one
cannot be used to remove the second factor.

## Instance settings

Retention is applied once a day by the worker: old jobs, unused accounts, dead sessions
and expired API keys. Each run is recorded in the audit trail as `retention.…` or
`user.disabled_inactive`.

**Admin, Settings** holds what applies to the whole deployment. The scalar
switches — sessions, two-factor, scanning defaults, pivot limits, retention —
are changed one at a time. The other groups are **sections**: a subsystem saved
as a whole, because its fields only make sense together, each with a **Test
connection** button that probes the values *before* they are saved.

A field pinned by an environment variable is shown read-only with a *Managed by
the environment* badge, and the endpoint refuses it too: hiding an input is a
courtesy, not a control.

### Network and certificates

The proxy every outbound call goes through, and the certificate authorities it
trusts. Paste your internal root CA in PEM form to reach a service with a
private PKI, or to work behind a TLS-inspecting proxy. There is deliberately no
switch to disable verification: trusting your own authority is the supported
answer, and the bundle is held in memory rather than written to disk.

The route applies to analyzers, connectors and the assistant at once. The worker
re-reads it at the start of each job, so a change reaches analyzer traffic
without a restart.

### Assistant

The chatbot talks to an inference server **you** run: Ollama, or anything
speaking the OpenAI API (vLLM, llama.cpp, LocalAI, TGI). Never publish that
server's port — most have no authentication at all. The browser never calls it;
the backend does, through the network settings above.

**Test connection** lists the models the server actually serves, so a typo in
the model name is caught before an analyst meets it.

**Agent mode** lets the model call the XenoProxy API. Three things bound it:

- it uses the session of the analyst who is chatting, so it can never read a job
  they could not read or do what they could not do;
- write tools (submit a scan, tag a job) exist only when **Allow writes** is on,
  and the check is enforced on the call, not only on the catalogue;
- the loop stops at **Maximum steps**.

Every tool call is logged, and the analyst sees the full trace under each
answer. The system prompt is editable, and an empty one falls back to the
shipped default shown beside it.

### Investigations (experimental)

Off by default: the menu is hidden and the API answers `404`. **Passive scans** ask third parties;
**Active scans** visit the target itself, so allow them only for assets your team may test.

- **Shodan API key**: opens the pivots on favicon, certificate, JARM, title, tracker and SSH key.
  Shodan reserves this search for paid memberships.
- **urlscan.io API key**: optional. Without it the quota is lower and the search covers 30 days.

Cases are private to their owner and the people they add, and **you do not see them as an
administrator**. A case whose owner's account is deleted becomes visible to you.

### Configuration transfer

**Export** downloads every setting and section as JSON. It carries **no
credential**: moving an API key between instances through a browser download is
how a key ends up in a ticket. **Import** validates the whole document before
applying anything, keeps this instance's own secrets, and skips what the
environment pins here.


## Enabling public submission

Public mode lets anyone who can reach the API submit an IP, domain, URL or hash **without an
account**. It is meant for a landing page or a "check this link" form. It is off by default,
and while it is off both public routes answer `404`, as if they did not exist.

It is a switch in the interface, so it can be turned on and off without restarting the stack.
Only an administrator can change it, and every change is written to the audit log.

1. Open **Settings**, section **Security**, and turn on **Public submission (no account)**.
   It takes effect immediately.

2. Check it. A request without a token must now return `201` instead of `404`:

   ```bash
   curl -s -X POST https://xenoproxy.example.org/api/v1/public/submissions      -H 'Content-Type: application/json' -d '{"value": "example.com"}'
   ```

To switch it off, turn the same switch off. Jobs already created stay in the history.

> The old `XENOPROXY_PUBLIC_SUBMISSION` environment variable is no longer read. A deployment
> that relied on it must turn the switch on once in Settings.

### What a public caller gets

- The job always runs the **Public submission** playbook, at **TLP:CLEAR**. The caller
  cannot choose sources, connectors, pivots or a TLP, and private addresses are refused.
- The answer holds the observable, the verdict, and each source's status and verdict. It
  never holds the requester, groups, raw provider responses or stored paths.
- The random job identifier is the only key to read a result back. Anyone who has the link
  can read it; nobody can list the others.
- Each caller is limited to **10 submissions per hour per client address**.
- Humans get a page at **`/public`**: no menu, one box to submit, the allowance left this
  hour, a sign-in link at the top right, and only the result of the submission they just made
  (remembered for the browser tab, never listed).
- `GET /api/v1/public/quota` returns the caller's remaining allowance without spending it.

### Restricting it to some addresses

Under **Settings, Security**, **Public submission: allowed addresses** takes addresses and
networks separated by commas or spaces, for example `192.0.2.0/24 203.0.113.7 2001:db8::/32`.
Empty means everyone. Once set, any other address gets `403` on the page, the quota and the
result routes. This relies on the client address, so set `BACKEND_TRUSTED_PROXY_COUNT`
correctly (see below).

### Before you switch it on

- **Quotas.** Every submission is sent to every source in the playbook, so your own API
  quotas are spent on the public's behalf. Open **Admin, Playbooks**, find *Public
  submission* and keep only the sources you can afford to spend.
- **Disclosure.** TLP:CLEAR means sources that publish or index an observable may run. If
  that is not acceptable, remove them from the playbook.
- **Client address.** Behind a reverse proxy, set `BACKEND_TRUSTED_PROXY_COUNT` to the
  number of proxies in front of the API (default `1`). A wrong value makes every visitor
  share one address, and so one limit, or lets a caller choose their own address.
- **Exposure.** Put the instance behind your usual reverse proxy and its own rate limit. The
  limit inside XenoProxy is per process and in memory; it is a safety net, not a firewall.

### Following what the public does

Public jobs appear in the history with the origin **public**, filterable with
`origin=public`, and each submission is written to the audit trail as `job.create_public`.
They count in the service statistics like any other job.

## Giving a script access to the API

A script uses a **personal token**: it acts as the person who created it, with exactly their
permissions. Give an automation its own account with the narrowest role that works (an
analyst role is enough to submit and read), and have that account create the token under
**My access**. The token is shown once; revoke and replace it when a person leaves or the
token leaks.

- Revoking a token takes effect on the next request. Disabling the account revokes all of
  its tokens at once.
- A token expires after 365 days by default (1 to 3650 when created). Rotate before then.
- Every call is audited with the token that made it.
- A token is rate-limited like a session: 60 writing calls per minute per client address on
  `/api/v1/jobs`. A script that gets `429` should wait and retry.

The recipes for submitting and reading results are in the analyst help and in
[docs/api.md](../api.md). The MCP servers, for agents, are enabled under **Settings › MCP**.

## YARA rules

The `yara_local` analyzer scans files with the rules in the `yara_rules` volume. Put your own
`.yar` files in its `custom/` folder (or bind-mount a host folder there). **Admin, YARA
rules** also pulls public rulesets on demand. A pull is never scheduled and never runs by
itself: you press it, and the overview shows how many rule files each source holds. A source
that reports `files: 0` was reached but matched nothing, which usually means the path prefix
in its definition is wrong.

Rules are only read and compiled. A rule cannot run code, and the scan never executes the
sample.

## Xeno-Score: reliability, decay, vetoes and lists (alpha)

The Xeno-Score is a second opinion shown beside the job verdict. It has two numbers: a malicious score (0-100, built only from the analyzers that answered) and a confidence (0-100%, how much of the expected coverage answered). The job verdict stays the worst verdict any source reported, and the score never changes it, vetoes included. Open Admin, Xeno-Score (the `settings:manage` permission). Changes apply to the next page load, with no restart and no rescan, because the score is computed when a job is read, not stored.

The method is a Noisy-OR, `S = 1 - Π(1 - p_i × w_i)`, not an average: independent sources that agree reinforce each other, and a quiet provider never dilutes a detection. `p_i` is the strength of the verdict and `w_i` the reliability of the analyzer after time decay.

- Reliability: how much an analyzer is trusted (0-100, default 40; VirusTotal 90, AbuseIPDB 70). It can be overridden per observable type. 0 leaves the analyzer out and lists it as excluded.
- Verdict strength: what a Suspicious (50 by default) and a Malicious (100) verdict are worth. A Clean verdict adds nothing to the score but raises the confidence. Unknown or failed analyzers are skipped.
- Time decay: the weight of a source halves every half-life, counted from the provider's last-seen date, or from when the analyzer ran. Defaults in days: IP 30, domain 180, URL 60, phone and crypto 365, other 180. Hash and file never decay. A cached answer keeps the date of the original lookup.
- Bands and minimum sources: Clean below the Suspicious threshold (25), Suspicious from it, Malicious from the Malicious threshold (60). With fewer answering sources than the minimum the band reads Unknown (vetoes are exempt).
- Allowlist: observables forced to 0, exact or with their subdomains (an internal NSRL/Tranco-style list). The hard-block list forces 100. A hard block wins over an allowlist match. The RefExposer override (a referential set to Clean) also forces 0, and can be switched off here.
- Reference lists (Tranco, NSRL): for an instance that does not run RefExposer. Off by default. Tranco (a rank,domain CSV, top N ranks, 10 000 by default) vetoes to 0 a domain or URL whose exact host is listed, with a leading "www." ignored; sub-domains of a ranked host are not trusted. NSRL (the RDS CSV, or one digest per line) vetoes to 0 a hash or file whose SHA-1 or MD5 is listed. Place the vendor file in the import folder (`score_lists_dir/import`), then import it from the Xeno-Score page. Nothing is downloaded. The import runs in the background (the NSRL archive can take minutes): the list shows "Importing…" and the page updates when it ends, with the error if it failed. One import per list at a time, and a list cannot be cleared while it imports. Re-importing replaces the list; an import that fails leaves the previous list in place. The preview on the same page checks the typed observable against a list whose switch is on, so a listed domain or hash shows the veto there too. In Docker, `score_lists_dir` is the `score_lists` volume. A hard-block match still wins over both lists. Trust is not proof: a popular domain can be compromised and a known-good file can be a trojanised copy, so the veto only lowers the score.
- Display: the score can be switched off, or hidden from results or from the HTML report separately.
- Preview: apply the draft to sample answers, with the same rules as the server. Nothing is saved until you press Save.

On a job, "How this score was computed" lists the formula, each analyzer's verdict, initial weight, decay and final weight, its share of the points, and any veto. Settings saved by the earlier weighted-average version (weights, points per verdict) are ignored. A lone Malicious VirusTotal verdict now gives 90, not 100.

The settings are also part of the configuration export and import.

## RefExposer: referentials and verdicts (alpha)

The RefExposer analyzer searches your own reference tables. Set the base URL and the API token in Admin, Plugins & keys, enable it, then open Admin, RefExposer.

The page lists the referentials the token can read. Press Watch to add one to the watch list, then choose the verdict a match in that referential gives: Clean for an allow-list, Malicious for a blocklist, Suspicious, or Unknown to keep the match as context only. Changes apply at once.

Each watched referential also lists its columns. Select up to five to turn their values into tags on the result: a text value becomes `column:value` (for example `customer:Acme`), and a yes/no column becomes a flag named after the column when a matching row says yes. Empty cells give nothing, and at most ten values per column are kept. Tags come from the matched rows only, so a referential with masked personal data gives the masked value. Tested on mocks only.

Each watched referential also has a "Tag on match" field. Whatever you type there is added to the tags of the job and to the RefExposer node of the detection graph whenever that referential holds the observable. The node takes the colour of its verdict (green for Clean, red for Malicious).

- Only watched referentials are searched. When several match, the most severe verdict wins (Malicious, then Suspicious, then Clean, then Unknown).
- Override: on a referential set to Clean, tick "Override". A match then lifts a Malicious job verdict to Clean, so an internal allow-list can settle a false positive from a threat feed. Only the Malicious verdict changes: the malicious reports stay visible on the job, Suspicious stays Suspicious, and the Xeno-Score is not changed. Use it sparingly, since a stale allow-list entry hides a real threat.
- With an empty watch list the analyzer searches everything the token can read, and the older `referentials` and `hit_verdict` options apply.
- The token only sees what it was granted in RefExposer. A watched referential the token can no longer read is flagged and simply never matches.
- The listing and the searches reach your RefExposer instance only; nothing is sent elsewhere.

### Pushing verdicts into RefExposer (alpha)

The `refexposer_export` connector writes each analysis into an internal referential of RefExposer, one row per observable, updated on every new analysis. Set the base URL and the token in Admin, Plugins & keys, then enable it.

- The referential (default id `xenoproxy-verdicts`) is created by Xeno when it is missing. The token must belong to an administrator or advanced RefExposer account for that.
- Only Malicious and Suspicious verdicts are pushed by default; change the `verdicts` option to widen it.
- Every TLP level is pushed, RED included, because the target is your own instance. At TLP:RED the instance must be on a private address, otherwise the export is skipped. Switch off the trusted internal option to apply the usual cap.
- This referential is never offered in the watch list above, and saving it there is refused: Xeno would otherwise find its own verdicts and call them a match. In the "search everything" mode (empty watch list) it would still be found, so keep a watch list.
- Tested on mocks only, not against a live RefExposer.

## Indicators of compromise and sync (alpha)

The IOCs page (sidebar, IOCs) lists the IPs, domains, URLs and hashes compiled from your analyses, with the verdict, the source that gave each one and the jobs behind it. Each job also shows its own indicators on the Overview tab. Nothing is stored: the set is computed from the reports when it is read.

An indicator comes from one of three places:

- **Observable**: the analysed value itself, when the job verdict is Suspicious or Malicious. Hashes of samples count here.
- **Related**: an IP or a domain an analyzer reported (a resolution or a reverse-DNS name), carrying the verdict of that analyzer. Nameservers and certificate names are left out, since they are shared infrastructure.
- **Xeno-Score**: an observable with no verdict whose Xeno-Score reaches the threshold (60 by default, set with `min_score`).

Only jobs at TLP CLEAR, GREEN or AMBER are exported, internal addresses and names are dropped, and every value is checked before it leaves. The caller needs the `jobs:export` permission and only sees the jobs it may see.

Ways to pull the same set, all authenticated with a token:

- `GET /api/v1/iocs`: JSON, paged (`limit`, `offset`, `next_offset`). Filters: `days`, `type` (`ip`, `domain`, `url`, `hash`), `min_verdict`, `min_score`, `include_score`, `include_related`, and `since` to fetch only what was seen after an instant. This is the one to use from RefExposer or a script.
- `GET /api/v1/iocs/stix`: a STIX 2.1 bundle with one `indicator` per value.
- `/api/v1/taxii2/`: a minimal read-only TAXII 2.1 server with one collection, for OpenCTI or another platform to poll. Use `added_after` to fetch only what changed.
- `GET /api/v1/jobs/{id}/iocs`: the indicators of one analysis.

Each indicator keeps the same STIX identifier from one pull to the next, so a platform updates its record rather than adding a duplicate. This is an alpha: it was written against the specification and tested on synthetic jobs only, not against a live OpenCTI or another TAXII client. The OpenCTI and webhook connectors still push on their own; this is the pull side.

## Skouedlabs RDAP Proxy (alpha)

The `skouedlabs_rdap` analyzer reads RDAP and WHOIS through your own RDAP proxy. In Admin, Plugins & keys, set the proxy URL (for example `https://rdap.internal`) and, only if the proxy has authentication on, a token (`rdp_...`, created with the proxy's CLI). Then enable it.

- A 401 without a token means the proxy wants one; with a token, that the token was refused.
- A 429 is the proxy's own rate limit (60 a minute by default); raise it on the proxy or give the token an unlimited rate.
- Private addresses are allowed by default, since the proxy usually runs on the internal network.

## File inspection

Every uploaded file is read on the instance and recorded with its hashes, format, size and
entropy, and a first-minute triage of what is suspicious in it. Nothing is executed and
nothing leaves the instance, so it runs at every TLP level. It is shown on the job page and
in `sample.details.inspection` of the API. It never changes a verdict or a score. See the
analyst help for what it looks for and what it cannot tell.

Uploads are limited to 20 MiB by default (`BACKEND_MAX_UPLOAD_BYTES`), and the reverse proxy
accepts 22 MiB so the multipart envelope fits. Raise both together to accept larger files. Other routes keep the 2 MiB body limit. Archives are
read in memory, one level deep, with caps on the number and size of their members.

The local analyzers (`yara_local`, `file_info`, `strings_info`, `doc_info`, `apk_info`,
`capa_info`) run on every uploaded file, whatever the file's type. Nothing leaves the
instance for them.

Joe Sandbox is the only analyzer that sends a file out, and only when both switches are on:
**Settings, Scanning, Allow a submitted file to be sent to a provider**, and the analyzer's
own `send_file` option in its configuration. Either one off keeps the file in.

## Outbound proxies

**Settings › Network** holds a set of proxy profiles, created and edited in the page itself (type, host, port, user name, password): HTTP, HTTPS, SOCKS5 (with or without
user name and password) and SOCKS5h. SOCKS4 and SOCKS4A are refused, because the HTTP client
does not speak them. Passwords are stored encrypted and never shown again.

A profile is chosen per analysis: each analyzer can be assigned a profile, and a default
profile applies to the rest. This is how traffic that must not leave from the server's own
address is sent through your machine or a VPN exit. A profile marked **approved for RED**
is the only kind that TLP:RED material may use; the scan form can also force one analysis through chosen profiles, which then override the assignments and the default; with no such profile, a RED analysis that
needs the network is refused instead of leaving the deployment.

Each plugin report records the route its requests really took: the profile name, `direct`, `network proxy` (the global outbound proxy, no profile), `mixed` (several of those), or `cache` (the result was reused, nothing was sent). Only the profile name is stored, never the proxy address or its credentials. The job page shows the count per route.

## Screenshots (alpha)

A page can be captured as a PNG, from the API (`POST /api/v1/captures`, then
`GET /api/v1/captures/{id}/image`). The browser runs in its own container, `screenshot`,
because the backend and the worker are not allowed to start processes.

To turn it on, set `XENOPROXY_CAPTURES=true` and start the stack with `--build`. The service
sits on an internal network reachable only by the worker, authenticates it with a generated
token, and refuses private, loopback, link-local and metadata addresses, including those a
page redirects to. Chromium runs without its own sandbox; the container (read-only, no
capabilities, memory and process limits) is the isolation.

The proxy is the one assigned to `screenshot` in the proxy profiles. TLP:RED captures are
refused unless that profile is approved for RED. Images are kept in the database with no
expiry yet; delete old rows if space matters. SOCKS5 with authentication is supported;
SOCKS4 is not.
