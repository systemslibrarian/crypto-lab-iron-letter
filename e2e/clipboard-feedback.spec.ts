import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('Iron Letter reports a refused copy and associates delayed feedback with its original panel', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    const blocked = () => Promise.reject(new DOMException('Clipboard blocked by fixture', 'NotAllowedError'));
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: blocked }, configurable: true });
  });
  await page.goto('.');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  await page.locator('#btn-keygen').click();
  await page.locator('#seal-message').fill('Fictional library announcement');
  await page.locator('#btn-seal').click();
  await expect(page.locator('#open-ciphertext')).not.toHaveValue('');

  const copy = page.getByRole('button', { name: 'Copy ciphertext to clipboard' });
  const status = page.locator('#ciphertext-copy-status');
  await copy.press('Enter');
  await expect(status).toHaveText('The browser blocked copying. Ciphertext was not copied.');
  await expect(copy).toBeFocused();

  const share = page.getByRole('button', { name: 'Copy share URL' });
  await share.press('Enter');
  await expect(page.locator('#share-copy-status')).toHaveText('The browser blocked copying. Share URL was not copied.');
  await expect(share).toBeFocused();
  const axe = await new AxeBuilder({ page }).include('#ciphertext-copy-status').include('#share-copy-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);

  await page.evaluate(() => {
    navigator.clipboard.writeText = () => new Promise<void>(resolve => {
      document.addEventListener('finish-copy-test', () => resolve(), { once: true });
    });
  });
  await copy.press('Enter');
  await page.locator('#seal-message').fill('Updated classroom draft');
  await expect(copy).toHaveCount(0);
  await page.evaluate(() => document.dispatchEvent(new Event('finish-copy-test')));
  await expect(status).toContainText('Earlier ciphertext copied.');

  await share.press('Enter');
  await page.locator('[data-tab="compare"]').click();
  await page.evaluate(() => document.dispatchEvent(new Event('finish-copy-test')));
  await expect(page.locator('#share-copy-status')).toHaveCount(0);
  expect(errors).toEqual([]);
});
