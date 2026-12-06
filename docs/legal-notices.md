# Legal notices

[Documentation](README.md) · [Configuration](configuration.md) · [Users and rights](users-and-rights.md)

Three notices an administrator can write, in **Admin › Settings › Legal notices**. They
carry the terms of use and the logging notice of an instance. The sign-in notice is written
in Markdown; the banners are a single line each. Raw HTML is never interpreted and images are
never loaded.

| Notice | Where | Blocking |
|---|---|---|
| Sign-in notice | Shown once a signed-in analyst reaches the workspace | Yes: the analyst accepts, or is signed out |
| Scan banner | Full-width strip at the top of the scan page, for signed-in analysts | No |
| Public banner | Full-width strip at the top of the public scan page, for anonymous visitors | No |

## The sign-in notice

- The analyst reads the text and chooses **I accept these terms** or **Refuse and sign out**.
- Refusing ends the session. Nothing about the refusal is kept on the account, so the notice
  comes back at the next sign-in. The refusal itself is written to the audit log
  (`auth.legal_refused`).
- An acceptance counts for **24 hours** from the moment it is given. Afterwards the analyst is
  asked again. The acceptance, its time and the version of the text are kept on the account
  and in the audit log (`auth.legal_accepted`).
- Editing the title or the body changes the version of the notice, so every analyst is asked
  again, whatever the 24 hours. Editing a banner does not.
- The gate is enforced by the server, not only by the interface. Every route that requires a
  permission answers `403 LEGAL_NOTICE_REQUIRED` until the notice is accepted. The routes that
  let the analyst read the text, accept, refuse or sign out stay reachable.
- If an acceptance lapses while a page is open, the next refused request brings the notice back
  without a reload.

Users created through single sign-on, LDAP or a trusted proxy are asked the same way. An API
key is bound to its account, so an automated caller of an account that has not accepted gets
the same refusal, and must have the owner accept in the interface first.

### Markdown

Supported: headings (`#`, `##`, `###`), paragraphs, bullet and numbered lists, `>` quotes,
`---` rules, fenced code, and inline `**bold**`, `*italic*`, `` `code` `` and
`[label](https://example.com)`. A link is kept only for `http`, `https` and `mailto`
addresses and opens in a new tab; any other address (such as `javascript:`) is shown as
plain text. Images and raw HTML are not supported.

## The banners

Both banners are informational. They never block a page. They are shown only when they are
enabled and have a text, and each has a tone (`info`, `warning` or `danger`) that sets its
colour and icon. A banner is **one line**: a line break is refused when saving, and a text
too long for the window is cut with an ellipsis. It may carry `**bold**` and
`[label](url)` links.

The public banner is read without a session (`GET /api/v1/public/legal/banners`), since it is
shown to anonymous visitors. It only carries the text an administrator wrote.

## Limits

- Title: 200 characters. Sign-in body: 8000 characters. Banner text: 300 characters, no line break.
- An enabled notice or banner needs a body (banner: a text); saving an empty one is refused.

## Where the logic lives

| Part | Location |
|---|---|
| Settings section and validation | `backend/app/services/settings_sections.py` (`LegalSettings`) |
| Version and 24-hour rule | `backend/app/services/legal.py` |
| Enforcement | `backend/app/api/deps.py` (`require`) |
| Routes | `backend/app/api/v1/auth.py` (`/auth/legal`, `accept`, `refuse`), `backend/app/api/v1/public.py` (`/public/legal/banners`) |
| Interface | `frontend/src/features/legal/`, `frontend/src/components/ui/LegalBanner.tsx` |

The texts are an administrator's responsibility: XenoProxy shows them, it does not write them,
and a deployment should have them reviewed by its own legal team.
