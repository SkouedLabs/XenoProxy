/**
 * Turns the scan form into the API calls that reproduce it.
 *
 * The commands only ever carry a placeholder for the key: a real token is never
 * written into the page, so a screenshot or a copy-paste cannot leak one.
 */

import type { SubmitPayload } from './api';

export const KEY_PLACEHOLDER = '$XENOPROXY_API_KEY';

/** Quote a value for a POSIX shell, single quotes being the only safe wrapper. */
export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** The body as the API receives it: empty optional lists are left out. */
export function requestBody(payload: SubmitPayload): Record<string, unknown> {
  const body: Record<string, unknown> = { observable: payload.observable };
  if (payload.analyzers.length > 0) body.analyzers = payload.analyzers;
  if (payload.connectors.length > 0) body.connectors = payload.connectors;
  if (payload.pivots.length > 0) body.pivots = payload.pivots;
  if (payload.playbook) body.playbook = payload.playbook;
  if (payload.tags.length > 0) body.tags = payload.tags;
  if (payload.force_rescan) body.force_rescan = true;
  if (payload.tlp) body.tlp = payload.tlp;
  if (payload.through_proxy) {
    body.through_proxy = true;
    if (payload.proxy_profiles.length > 0) body.proxy_profiles = payload.proxy_profiles;
  }
  return body;
}

export function submitCommand(origin: string, payload: SubmitPayload): string {
  const json = JSON.stringify(requestBody(payload), null, 2);
  return [
    `curl -sS -X POST ${shellQuote(`${origin}/api/v1/jobs`)} \\`,
    `  -H "Authorization: Bearer ${KEY_PLACEHOLDER}" \\`,
    `  -H 'Content-Type: application/json' \\`,
    `  -d ${shellQuote(json)}`,
  ].join('\n');
}

export function submitFileCommand(origin: string, payload: SubmitPayload): string {
  const { observable, ...rest } = requestBody(payload);
  void observable;
  return [
    `curl -sS -X POST ${shellQuote(`${origin}/api/v1/jobs/file`)} \\`,
    `  -H "Authorization: Bearer ${KEY_PLACEHOLDER}" \\`,
    `  -F 'file=@/path/to/sample' \\`,
    `  --form-string options=${shellQuote(JSON.stringify(rest))}`,
  ].join('\n');
}

export function resultCommands(origin: string): { title: string; command: string }[] {
  const base = `${origin}/api/v1/jobs`;
  const auth = `-H "Authorization: Bearer ${KEY_PLACEHOLDER}"`;
  return [
    {
      title: '1. Keep the "id" of the response, then poll until "status" is no longer PENDING or RUNNING',
      command: `curl -sS ${auth} ${shellQuote(`${base}/<job_id>`)}`,
    },
    {
      title: '2. The verdict, score and every source are in that same document ("verdict", "reports")',
      command: `curl -sS ${auth} ${shellQuote(`${base}/<job_id>`)} | jq '{status, verdict, reports: [.reports[] | {plugin_name, status}]}'`,
    },
    {
      title: '3. The raw output of one source',
      command: `curl -sS ${auth} ${shellQuote(`${base}/<job_id>/reports/<plugin_name>/raw`)}`,
    },
    {
      title: '4. A full export (format: json, markdown or html)',
      command: `curl -sS ${auth} ${shellQuote(`${base}/<job_id>/export?format=markdown`)}`,
    },
  ];
}
