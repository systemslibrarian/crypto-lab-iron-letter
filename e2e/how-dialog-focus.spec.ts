import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('How It Works contains the tab order and restores keyboard focus', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.addInitScript(() => {
    const ready = new Promise<void>((resolve) => {
      window.addEventListener('finish-dialog-self-check', () => resolve(), { once: true });
    });
    crypto.subtle.generateKey = new Proxy(crypto.subtle.generateKey, {
      async apply(target, receiver, args) {
        await ready;
        return Reflect.apply(target, receiver, args);
      },
    });
  });
  await page.goto('.');
  const opener = page.getByRole('button', { name: 'How It Works' });
  await opener.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'How It Works' });
  const close = dialog.getByRole('button', { name: 'Close' });
  const last = dialog.locator('button, a[href], [tabindex="0"]').last();
  await expect(close).toBeFocused();
  await opener.evaluate((button) => button.focus());
  await expect(close).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(last).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(close).toBeFocused();

  await page.evaluate(() => window.dispatchEvent(new Event('finish-dialog-self-check')));
  await expect(page.locator('#self-test-status')).toContainText('WebCrypto self-check passed');
  await expect(dialog).toBeVisible();
  await expect(close).toBeFocused();
  const audit = await new AxeBuilder({ page }).include('#modal-how')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);

  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(opener).toBeFocused();
});
