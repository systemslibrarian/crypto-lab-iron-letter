import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('editing the Iron Letter draft retires a pending seal and preserves the new text', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  await page.locator('#btn-keygen').click();
  await expect(page.locator('#seal-recipient-pk')).not.toHaveValue('');
  const draft = page.locator('#seal-message');
  const ciphertext = page.locator('#open-ciphertext');
  await draft.fill('First classroom message');
  await page.evaluate(() => {
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    let resume = () => {};
    const wait = new Promise<void>((resolve) => { resume = resolve; });
    const marker = document.createElement('button');
    marker.id = 'finish-sealing';
    marker.addEventListener('click', resume, { once: true });
    crypto.subtle.encrypt = async (...args) => {
      crypto.subtle.encrypt = encrypt;
      document.body.append(marker);
      await wait;
      return encrypt(...args);
    };
  });
  await page.locator('#btn-seal').click();
  await expect(page.locator('#finish-sealing')).toBeAttached();
  await draft.fill('Second classroom message');
  await page.locator('#finish-sealing').evaluate((marker: HTMLElement) => { marker.click(); marker.remove(); });
  await expect(page.locator('#btn-seal')).toBeEnabled();
  await expect.soft(ciphertext).toHaveValue('', { timeout: 750 });
  await expect.soft(draft).toHaveValue('Second classroom message', { timeout: 750 });

  await draft.fill('Second classroom message');
  await page.locator('#btn-seal').click();
  await expect(ciphertext).not.toHaveValue('');
  await page.locator('#btn-open').click();
  await expect(page.locator('#open-plaintext')).toHaveText('Second classroom message');

  for (const width of [390, 1280]) {
    await page.setViewportSize({ width, height: 850 });
    const scan = await new AxeBuilder({ page })
      .include('#seal-message')
      .include('#seal-recipient-pk')
      .include('#seal-output')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(scan.violations).toEqual([]);
  }
});
