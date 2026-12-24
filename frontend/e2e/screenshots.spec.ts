/**
 * Captures the README screenshots from the running application.
 *
 * It signs in, seeds a few fictitious jobs through the API, waits for them to
 * finish, then photographs the three views an operator sees first.
 */

import { expect, test, type Page } from '@playwright/test';

import { DEMO_ADMIN, DEMO_OBSERVABLES } from './fixtures/demo-data';
import { signIn } from './fixtures/sign-in';

const SHOTS = '../docs/screenshots';

test.describe.configure({ mode: 'serial' });

async function seed(page: Page): Promise<void> {
  const ids: string[] = [];
  for (const [index, observable] of DEMO_OBSERVABLES.entries()) {
    const response = await page.request.post('/api/v1/jobs', {
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
        'Idempotency-Key': `demo-seed-${index}-0000-4000-8000-000000000000`,
      },
      data: {
        observable: observable.value,
        analyzers: [],
        connectors: [],
        pivots: [],
        playbook: observable.playbook,
        tags: [...observable.tags],
        force_rescan: false,
      },
    });
    // A silent failure here used to leave the captures showing whatever was
    // already in the database, so the seed must be loud.
    expect(response.ok(), await response.text()).toBeTruthy();
    ids.push(((await response.json()) as { id: string }).id);
  }
  for (const id of ids) {
    await expect
      .poll(
        async () => {
          const job = await page.request.get(`/api/v1/jobs/${id}`);
          return ((await job.json()) as { status: string }).status;
        },
        { timeout: 240_000, intervals: [2000] },
      )
      .toMatch(/^(SUCCESS|PARTIAL_FAILURE|FAILED)$/);
  }
}

test('capture the README screenshots', async ({ page }) => {
  test.skip(!DEMO_ADMIN.password, 'Set XENOPROXY_DEMO_PASSWORD to capture screenshots.');

  await signIn(page);
  test.setTimeout(300_000);
  await seed(page);

  // New scan, filled in, with the detected type and the compatible sources.
  await page.goto('/scan');
  await page.locator('#observable').fill('93.184.216[.]34');
  await expect(page.getByText('Refanged')).toBeVisible();
  // Preselected for an account without a default playbook.
  await expect(page.getByRole('radio', { name: /Free sources only/ })).toBeChecked();
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${SHOTS}/new-scan.png`, fullPage: false });

  // Team history.
  await page.goto('/jobs');
  await expect(page.getByRole('heading', { name: 'Jobs' })).toBeVisible();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: `${SHOTS}/jobs-list.png`, fullPage: false });

  // A finished job, with its aggregated verdict and its sources.
  await page.locator('tbody tr', { hasText: 'example.com' }).click();
  await expect(page.getByText('Aggregated verdict')).toBeVisible();
  await page.waitForTimeout(2500);
  await page.screenshot({ path: `${SHOTS}/job-detail.png`, fullPage: false });

  // Administration: credentials and plugin activation.
  await page.goto('/admin/plugins');
  await expect(page.getByRole('heading', { name: 'Plugins and API keys' })).toBeVisible();
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${SHOTS}/admin-analyzers.png`, fullPage: false });

  // Administration: installed plugin packages.
  await page.goto('/admin/plugin-packages');
  await expect(page.getByRole('heading', { name: 'Plugin packages' })).toBeVisible();
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${SHOTS}/admin-plugins.png`, fullPage: false });
});
