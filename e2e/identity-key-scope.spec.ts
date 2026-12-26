import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the identity lesson explains the fresh classroom key and assumed trust', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const panel = page.locator('section').filter({ has: page.getByRole('heading', { name: /Eve on the wire/ }) }).last();
  await expect(panel).toContainText('The lab generates fresh ECDH and ECDSA keypairs on each run.');
  await expect(panel).toContainText('Alice starts with Bob’s trusted identity public key for that run.');
  await expect(panel).toContainText('The signature covers Bob’s ECDH public-key bytes.');
  await expect(panel).toContainText('expiration, revocation or key rotation');
  const result = await new AxeBuilder({ page }).include('#identity-key-scope')
    .withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
