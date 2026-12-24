import { expect, test } from '@playwright/test';

import { signIn } from './fixtures/sign-in';

test('an administrator signs in and finds the search in the middle of the bar', async ({
  page,
}) => {
  await signIn(page);
  await page.waitForTimeout(600);

  const box = await page.locator('#global-search').boundingBox();
  const width = page.viewportSize()?.width ?? 0;
  const centre = (box?.x ?? 0) + (box?.width ?? 0) / 2;
  expect(box?.width ?? 0).toBeGreaterThan(0);
  expect(Math.abs(centre - width / 2)).toBeLessThanOrEqual(2);
});
