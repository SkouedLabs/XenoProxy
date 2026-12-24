import { afterEach, beforeEach, expect, test, vi } from 'vitest';

import { api, ApiError, apiRequest, setConfirmationAsker } from './api-client';

const calls: { url: string; init: RequestInit }[] = [];
let answers: Response[] = [];

function answer(status: number, body?: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), { status });
}

function refusal(status: number, code: string): Response {
  return answer(status, { error: { code, message: 'Refused.', request_id: 'req-1' } });
}

function header(index: number, name: string): string | null {
  return new Headers(calls[index]?.init.headers).get(name);
}

beforeEach(() => {
  calls.length = 0;
  answers = [];
  vi.stubGlobal('window', {
    location: { origin: 'https://app.example.com' },
    dispatchEvent: vi.fn(),
  });
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return answers.shift() ?? answer(204);
  });
});

afterEach(() => {
  setConfirmationAsker(null);
  vi.unstubAllGlobals();
});

test('every request carries the CSRF header and stays on the same origin', async () => {
  await api.get('/jobs');
  await api.post('/jobs', { observable: 'example.com' });
  for (const index of [0, 1]) {
    expect(header(index, 'X-Requested-With')).toBe('XMLHttpRequest');
    expect(calls[index]?.init.credentials).toBe('same-origin');
    expect(calls[index]?.init.redirect).toBe('error');
  }
});

test('only mutating requests carry an idempotency key, a new one per action', async () => {
  await api.get('/jobs');
  await api.post('/jobs', {});
  await api.post('/jobs', {});
  expect(header(0, 'Idempotency-Key')).toBeNull();
  expect(header(1, 'Idempotency-Key')).toBeTruthy();
  expect(header(1, 'Idempotency-Key')).not.toBe(header(2, 'Idempotency-Key'));
});

test('empty filters are left out and values are encoded', async () => {
  await api.get('/jobs', { q: 'a&b=c', page: 2, verdict: '', tag: undefined });
  expect(calls[0]?.url).toBe('/api/v1/jobs?q=a%26b%3Dc&page=2');
});

test('a refusal becomes an ApiError with the request identifier', async () => {
  answers = [refusal(409, 'CONFLICT')];
  const failure = await api.get('/jobs').catch((error: unknown) => error);
  expect(failure).toBeInstanceOf(ApiError);
  expect(failure).toMatchObject({ status: 409, code: 'CONFLICT', requestId: 'req-1' });
});

test('a confirmed action is sent again with the same idempotency key', async () => {
  answers = [refusal(403, 'CONFIRMATION_REQUIRED'), answer(200, { ok: true })];
  setConfirmationAsker(async () => true);
  await expect(apiRequest('/admin/users/1', { method: 'DELETE' })).resolves.toEqual({ ok: true });
  expect(calls).toHaveLength(2);
  expect(header(0, 'Idempotency-Key')).toBe(header(1, 'Idempotency-Key'));
});

test('a declined confirmation sends nothing more', async () => {
  answers = [refusal(403, 'CONFIRMATION_REQUIRED')];
  setConfirmationAsker(async () => false);
  await expect(api.delete('/admin/users/1')).rejects.toMatchObject({ status: 403 });
  expect(calls).toHaveLength(1);
});
