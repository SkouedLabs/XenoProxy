/**
 * API reference for the public submission, shown on the public page.
 *
 * It describes only what an anonymous caller can do: three routes, no token.
 * The limit shown is read from the live quota, so it never drifts from the server.
 */

import { ChevronDown } from 'lucide-react';
import { fill, rich, strings } from '@/lib/i18n';

interface Endpoint {
  method: 'GET' | 'POST';
  path: string;
  summary: string;
  request?: string;
  response: string;
  codes: Array<[string, string]>;
}

const SUBMISSION = `{
  "id": "3f0c5d52-8a41-4c8e-9b2e-6d1f0a7c2b19",
  "value": "example.com",
  "type": "domain",
  "status": "RUNNING",
  "verdict": "unknown",
  "created_at": "2026-01-01T10:00:00Z",
  "finished_at": null,
  "sources": [
    { "name": "virustotal", "status": "SUCCESS", "verdict": "clean" },
    { "name": "urlhaus", "status": "RUNNING", "verdict": "unknown" }
  ]
}`;

const ENDPOINTS: Endpoint[] = [
  {
    method: 'GET',
    path: '/api/v1/public/quota',
    summary: strings.publicApiDoc.submissionsLeftForYourAddressInThe,
    response: `{
  "limit": 10,
  "remaining": 9,
  "window_seconds": 3600,
  "reset_seconds": 3412
}`,
    codes: [
      ['200', strings.publicApiDoc.theAllowanceOfTheCallingAddress],
      ['403', strings.publicApiDoc.yourAddressIsNotAllowedToUsePublic],
      ['404', strings.publicApiDoc.publicSubmissionIsTurnedOffOnThis],
    ],
  },
  {
    method: 'POST',
    path: '/api/v1/public/submissions',
    summary: strings.publicApiDoc.submitAnIpAddressADomainAUrlOrAFile,
    request: `{ "value": "example.com" }`,
    response: SUBMISSION,
    codes: [
      ['201', strings.publicApiDoc.acceptedKeepTheIdItIsTheOnlyKeyToThe],
      ['403', strings.publicApiDoc.yourAddressIsNotAllowedToUsePublic],
      ['404', strings.publicApiDoc.publicSubmissionIsTurnedOffOnThis],
      ['422', strings.publicApiDoc.emptyValueMoreThan2048CharactersOrA],
      ['429', strings.publicApiDoc.theHourlyAllowanceIsUsedRetryAfter],
    ],
  },
  {
    method: 'GET',
    path: '/api/v1/public/submissions/{id}',
    summary: strings.publicApiDoc.readTheResultPollItUntilStatusIsNo,
    response: SUBMISSION,
    codes: [
      ['200', strings.publicApiDoc.theCurrentViewOfTheSubmission],
      ['404', strings.publicApiDoc.unknownIdOrNotAPublicSubmission],
    ],
  },
];

const FIELDS: Array<[string, string]> = [
  ['status', strings.publicApiDoc.pendingRunningSuccessPartialFailure],
  ['verdict', strings.publicApiDoc.cleanSuspiciousMaliciousOrUnknown],
  ['type', strings.publicApiDoc.ipDomainUrlHashPhoneCryptoOrGeneric],
  ['sources', strings.publicApiDoc.oneEntryPerAnalyzerItsOwnStatusAnd],
];

function curlExample(origin: string): string {
  return `# 1. Submit
curl -s -X POST ${origin}/api/v1/public/submissions \\
  -H 'Content-Type: application/json' \\
  -d '{"value": "example.com"}'

# 2. Read the result with the id returned above, until "status" is final
curl -s ${origin}/api/v1/public/submissions/<id>`;
}

function pythonExample(origin: string): string {
  return `import time
import requests

base = "${origin}/api/v1/public"
job = requests.post(f"{base}/submissions", json={"value": "example.com"}, timeout=30)
job.raise_for_status()
job_id = job.json()["id"]

while True:
    result = requests.get(f"{base}/submissions/{job_id}", timeout=30).json()
    if result["status"] not in ("PENDING", "RUNNING"):
        break
    time.sleep(2)

print(result["verdict"], [(s["name"], s["verdict"]) for s in result["sources"]])`;
}

function Code({ children }: { children: string }) {
  return (
    <pre className="overflow-x-auto rounded-lg border border-border bg-surface-sunken p-3 text-xs leading-relaxed">
      <code>{children}</code>
    </pre>
  );
}

function MethodTag({ method }: { method: Endpoint['method'] }) {
  const tone = method === 'POST' ? 'bg-primary/15 text-primary' : 'bg-success/15 text-success';
  return (
    <span className={`rounded px-1.5 py-0.5 font-mono text-xs font-semibold ${tone}`}>
      {method}
    </span>
  );
}

export function PublicApiDoc({ limit, windowSeconds }: { limit?: number; windowSeconds?: number }) {
  const origin = window.location.origin;
  const hours = windowSeconds ? Math.max(1, Math.round(windowSeconds / 3600)) : null;

  return (
    <section className="mx-auto mt-12 max-w-2xl" aria-labelledby="public-api">
      <details className="group rounded-lg border border-border bg-surface-raised">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 focus-visible:shadow-focus focus-visible:outline-none">
          <span>
            <h2 id="public-api" className="text-sm font-medium">
              {strings.publicApiDoc.useItFromAScript}
            </h2>
            <span className="text-xs text-muted">
              {strings.publicApiDoc.publicApiNoAccountNoTokenThreeRoutes}
            </span>
          </span>
          <ChevronDown
            className="h-4 w-4 shrink-0 text-muted transition-transform group-open:rotate-180"
            aria-hidden
          />
        </summary>

        <div className="space-y-6 border-t border-border px-4 py-4 text-sm">
          <div className="space-y-2">
            <p className="text-muted">{strings.publicApiDoc.thePageAboveUsesTheSameApiNothing}</p>
            <ul className="list-disc space-y-1 pl-5 text-muted">
              <li>
                {rich(strings.publicApiDoc.baseUrlCode, {
                  code: <code className="font-mono text-text">{origin}/api/v1/public</code>,
                })}
              </li>
              <li>
                {strings.publicApiDoc.allowance}{' '}
                {limit && hours ? (
                  <>
                    {fill(strings.publicApiDoc.limitSubmissionsPerValueForEach, {
                      limit,
                      value:
                        hours === 1
                          ? strings.publicApiDoc.hour
                          : fill(strings.publicApiDoc.hoursHours, { hours }),
                    })}
                  </>
                ) : (
                  <>{strings.publicApiDoc.perAddressAndPerHourReadsAndTheQuota}</>
                )}
              </li>
              <li>{strings.publicApiDoc.everySubmissionRunsTheSameFixedSetOf}</li>
              <li>{strings.publicApiDoc.filesAreNotAcceptedHereSubmitTheHash}</li>
            </ul>
          </div>

          {ENDPOINTS.map((endpoint) => (
            <div key={`${endpoint.method} ${endpoint.path}`} className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <MethodTag method={endpoint.method} />
                <code className="break-all font-mono text-xs">{endpoint.path}</code>
              </div>
              <p className="text-muted">{endpoint.summary}</p>
              {endpoint.request ? (
                <>
                  <p className="text-xs font-medium text-muted">
                    {strings.publicApiDoc.requestBody}
                  </p>
                  <Code>{endpoint.request}</Code>
                </>
              ) : null}
              <p className="text-xs font-medium text-muted">{strings.publicApiDoc.response}</p>
              <Code>{endpoint.response}</Code>
              <table className="w-full text-xs">
                <tbody className="divide-y divide-border">
                  {endpoint.codes.map(([code, meaning]) => (
                    <tr key={code}>
                      <td className="w-12 py-1.5 pr-2 align-top font-mono font-semibold">{code}</td>
                      <td className="py-1.5 text-muted">{meaning}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}

          <div className="space-y-2">
            <p className="text-xs font-medium text-muted">{strings.publicApiDoc.resultFields}</p>
            <dl className="space-y-1.5 text-xs">
              {FIELDS.map(([name, meaning]) => (
                <div key={name} className="flex gap-3">
                  <dt className="w-16 shrink-0 font-mono font-semibold">{name}</dt>
                  <dd className="text-muted">{meaning}</dd>
                </div>
              ))}
            </dl>
          </div>

          <div className="space-y-2">
            <p className="text-xs font-medium text-muted">{strings.publicApiDoc.exampleWithCurl}</p>
            <Code>{curlExample(origin)}</Code>
            <p className="text-xs font-medium text-muted">
              {strings.publicApiDoc.exampleWithPython}
            </p>
            <Code>{pythonExample(origin)}</Code>
          </div>
        </div>
      </details>
    </section>
  );
}
