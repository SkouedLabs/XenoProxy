/**
 * Single HTTP entry point to the XenoProxy API.
 *
 * Every mutating call carries `X-Requested-With` (checked server side against
 * CSRF) and an `Idempotency-Key` generated once per user action, so a retry after
 * a flaky network never creates a second job.
 */

import { strings } from '@/lib/i18n';

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    request_id: string;
    details?: unknown;
  };
}

export const LEGAL_NOTICE_REQUIRED = 'LEGAL_NOTICE_REQUIRED';
export const LEGAL_REQUIRED_EVENT = 'xenoproxy:legal-required';

const CONFIRMATION_REQUIRED = 'CONFIRMATION_REQUIRED';
let askConfirmation: (() => Promise<boolean>) | null = null;

/** Register what asks for the password again; one dialog serves the whole app. */
export function setConfirmationAsker(asker: (() => Promise<boolean>) | null): void {
  askConfirmation = asker;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string;
  readonly details?: unknown;

  constructor(status: number, body: ApiErrorBody | null, fallback: string) {
    super(body?.error?.message ?? fallback);
    this.name = 'ApiError';
    this.status = status;
    this.code = body?.error?.code ?? 'UNKNOWN';
    this.requestId = body?.error?.request_id ?? '-';
    this.details = body?.error?.details;
  }
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function newIdempotencyKey(): string {
  if (typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export interface RequestOptions {
  method?: string;
  body?: unknown;
  signal?: AbortSignal;
  idempotencyKey?: string;
  query?: Record<string, string | number | boolean | undefined | null>;
}

let answeredAt = Date.now();
let clockOffset = 0;

/** Now on the server's clock, which is the one that ends the session. */
export const serverNow = () => Date.now() + clockOffset;

/** When the server last accepted a request, on its own clock. */
export const lastAnsweredAt = () => answeredAt;

function noteAnswer(response: Response) {
  if (!response.ok) return;
  const served = Date.parse(response.headers.get('Date') ?? '');
  if (!Number.isNaN(served)) clockOffset = served - Date.now();
  answeredAt = serverNow();
}

function buildUrl(path: string, query?: RequestOptions['query']): string {
  const url = new URL(`/api/v1${path}`, window.location.origin);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== '') {
        url.searchParams.set(key, String(value));
      }
    }
  }
  return url.pathname + url.search;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
  };

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (MUTATING.has(method)) {
    headers['Idempotency-Key'] = options.idempotencyKey ?? newIdempotencyKey();
  }

  const send = async () => {
    const response = await fetch(buildUrl(path, options.query), {
      method,
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      ...(options.signal ? { signal: options.signal } : {}),
    });
    noteAnswer(response);
    const text = response.status === 204 ? '' : await response.text();
    return { response, payload: text ? (JSON.parse(text) as unknown) : undefined };
  };

  let { response, payload } = await send();
  if (
    response.status === 403 &&
    (payload as ApiErrorBody | undefined)?.error?.code === CONFIRMATION_REQUIRED &&
    (await askConfirmation?.())
  ) {
    // The same headers, so the same idempotency key: it is still one action.
    ({ response, payload } = await send());
  }

  if (response.status === 204) {
    return undefined as T;
  }

  if (!response.ok) {
    const error = new ApiError(
      response.status,
      (payload as ApiErrorBody | undefined) ?? null,
      response.statusText,
    );
    // The legal acceptance lapsed while the page was open: the auth state re-reads
    // itself, which brings the notice back.
    if (error.code === LEGAL_NOTICE_REQUIRED) window.dispatchEvent(new Event(LEGAL_REQUIRED_EVENT));
    throw error;
  }
  return payload as T;
}

/** Download an export without leaving the current page. */
export async function apiDownload(path: string, filename: string): Promise<void> {
  const send = async () => {
    const response = await fetch(buildUrl(path), {
      headers: { 'X-Requested-With': 'XMLHttpRequest' },
      credentials: 'same-origin',
      cache: 'no-store',
    });
    noteAnswer(response);
    const text = response.ok ? '' : await response.text();
    return { response, failure: text ? (JSON.parse(text) as ApiErrorBody) : null };
  };
  let { response, failure } = await send();
  if (failure?.error?.code === CONFIRMATION_REQUIRED && (await askConfirmation?.())) {
    ({ response, failure } = await send());
  }
  if (!response.ok) throw new ApiError(response.status, failure, strings.apiClient.theExportFailed);
  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(objectUrl);
}

/**
 * A multipart upload.
 *
 * It does not go through `apiRequest`: that one serialises the body as JSON and
 * sets `Content-Type`, and a multipart body must be left to the browser so it
 * can write the boundary.
 */
export async function apiUpload<T>(
  path: string,
  form: FormData,
  options: { idempotencyKey?: string } = {},
): Promise<T> {
  const response = await fetch(buildUrl(path), {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
      'Idempotency-Key': options.idempotencyKey ?? newIdempotencyKey(),
    },
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    body: form,
  });
  noteAnswer(response);

  const text = await response.text();
  const payload = text ? (JSON.parse(text) as unknown) : null;
  if (!response.ok) {
    const error = new ApiError(
      response.status,
      payload as ApiErrorBody | null,
      response.statusText,
    );
    // The legal acceptance lapsed while the page was open: the auth state re-reads
    // itself, which brings the notice back.
    if (error.code === LEGAL_NOTICE_REQUIRED) window.dispatchEvent(new Event(LEGAL_REQUIRED_EVENT));
    throw error;
  }
  return payload as T;
}

export const api = {
  get: <T>(path: string, query?: RequestOptions['query']) =>
    apiRequest<T>(path, query ? { query } : {}),
  post: <T>(path: string, body?: unknown) => apiRequest<T>(path, { method: 'POST', body }),
  put: <T>(path: string, body?: unknown) => apiRequest<T>(path, { method: 'PUT', body }),
  patch: <T>(path: string, body?: unknown) => apiRequest<T>(path, { method: 'PATCH', body }),
  delete: <T>(path: string) => apiRequest<T>(path, { method: 'DELETE' }),
};
