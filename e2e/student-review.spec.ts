import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('student review: the P-256 envelope is a local profile', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('#btn-how').click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('Iron Letter ECIES-style P-256 profile');
  await expect(dialog).toContainText('32 zero salt bytes');
  await expect(dialog).toContainText('12-byte random IV, 16-byte tag, empty associated data');
  await expect(dialog).toContainText('Never repeat a GCM nonce with the same key');
  await expect(dialog).toContainText('no version or suite field');
  const result = await new AxeBuilder({ page }).include('[role="dialog"]')
    .withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
