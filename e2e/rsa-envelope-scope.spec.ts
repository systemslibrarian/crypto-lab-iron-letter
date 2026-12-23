import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the RSA seal describes the classroom format beside its encoded output', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('[data-tab="rsa2048"]').click();
  await page.locator('#btn-keygen').click();
  await expect(page.locator('#seal-recipient-pk')).not.toHaveValue('');
  await page.locator('#seal-message').fill('Lab π');
  await page.locator('#btn-seal').click();

  const ciphertext = page.getByRole('region', { name: 'Encrypted ciphertext as base64url' });
  await expect(ciphertext).toBeVisible();
  await expect(ciphertext).toHaveAccessibleDescription(/own byte layout.*no version or suite identifier.*matching RSA tab and classroom key/i);
  await expect(page.getByRole('button', { name: 'Copy ciphertext to clipboard' }))
    .toHaveAccessibleDescription(/own byte layout.*matching RSA tab and classroom key/i);
  await expect(page.locator('#seal-output')).toContainText('290 binary envelope bytes');

  await page.locator('#btn-open').click();
  await expect(page.locator('#open-plaintext')).toHaveText('Lab π');
  const scan = await new AxeBuilder({ page }).include('#seal-output')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
