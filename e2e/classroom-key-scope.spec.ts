import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the private-key input explains its classroom scope before any key is entered', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');

  const key = page.locator('#open-privkey');
  await key.focus();
  await expect(key).toBeFocused();
  await expect(key).toHaveAccessibleDescription(/classroom keys only.*exportable key bytes.*scripts or extensions.*clipboard, URLs or logs/i);
  await expect(key).toHaveAttribute('placeholder', 'Paste a matching classroom private key...');

  await page.locator('#btn-keygen').click();
  const reveal = page.getByText('Reveal private key', { exact: true });
  await expect(reveal).toBeVisible();
  await reveal.press('Enter');
  await expect(reveal.locator('..')).toContainText('clipboard, URLs and logs can retain copies');

  await page.locator('[data-tab="rsa2048"]').click();
  await expect(key).toHaveAccessibleDescription(/classroom keys only/i);
  const scan = await new AxeBuilder({ page }).include('#open-privkey').include('#open-key-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
