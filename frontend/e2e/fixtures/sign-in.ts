import { createHmac } from 'node:crypto';

import { expect, type Page } from '@playwright/test';

import { DEMO_ADMIN } from './demo-data';

/** Set on a new instance: the password the first administrator was given. */
const BOOTSTRAP_PASSWORD = process.env.XENOPROXY_BOOTSTRAP_PASSWORD ?? '';

/** The current RFC 6238 code: SHA-1, six digits, thirty seconds. */
function totp(secret: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secret.replace(/[\s=]/g, '')]
    .map((letter) => alphabet.indexOf(letter).toString(2).padStart(5, '0'))
    .join('');
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const digest = createHmac('sha1', key).update(counter).digest();
  const offset = (digest.at(-1) ?? 0) & 0x0f;
  const value = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 1_000_000).padStart(6, '0');
}

async function submitPassword(page: Page, password: string): Promise<void> {
  await page.goto('/');
  await page.locator('#username').fill(DEMO_ADMIN.username);
  await page.locator('#password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

/** A new administrator replaces the given password, then enrols an authenticator. */
async function setUpAccount(page: Page): Promise<void> {
  await page.locator('#setup-current').fill(BOOTSTRAP_PASSWORD);
  await page.locator('#setup-new').fill(DEMO_ADMIN.password);
  await page.locator('#setup-confirm').fill(DEMO_ADMIN.password);
  await page.getByRole('button', { name: 'Set the password' }).click();

  await page.getByRole('button', { name: 'Enrol an authenticator' }).click();
  const secret = await page.locator('p.break-all.font-mono').innerText();
  await page.locator('#mfa-enrol-code').fill(totp(secret));
  await page.getByRole('button', { name: 'Confirm', exact: true }).click();

  // Shown once: leaving this screen before they are saved would lose them.
  await expect(page.getByText('Your recovery codes')).toBeVisible();
  await page.waitForTimeout(1000);
  await page.getByRole('button', { name: 'I saved them' }).click();
}

/** Signs in and lands on the scan page, setting the account up first on a new instance. */
export async function signIn(page: Page): Promise<void> {
  await submitPassword(page, BOOTSTRAP_PASSWORD || DEMO_ADMIN.password);
  if (BOOTSTRAP_PASSWORD) await setUpAccount(page);
  await expect(page.getByRole('heading', { name: /What are we looking at/ })).toBeVisible();
}
