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
  await expect(draft).toBeFocused();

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

test('the Iron Letter workbench distinguishes the default key sample from a seal to another generated recipient', async ({ page }) => {
  await page.goto('.');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  await page.locator('#btn-keygen').click();
  const senderPublic = page.getByRole('region', { name: "Alice's public key value" });
  const recipient = page.locator('#seal-recipient-pk');
  const sample = page.getByRole('region', { name: 'Shared secret Bob derived, 32 bytes as hex' });
  await expect(sample).toHaveText(/^[0-9a-f]{64}$/);
  const sampleBytes = await sample.textContent();
  await expect(page.getByText('This is a separate key-generation sample.', { exact: false })).toBeVisible();
  await expect(recipient).not.toHaveValue(await senderPublic.innerText());

  await recipient.fill(await senderPublic.innerText());
  await page.locator('#seal-message').fill('Classroom round trip to a second generated key');
  await page.locator('#btn-seal').click();
  await expect(page.locator('#open-ciphertext')).not.toHaveValue('');
  await expect(sample).toHaveText(sampleBytes!);

  await page.getByText('Reveal private key', { exact: true }).click();
  const matchingPrivate = page.getByRole('region', { name: "Alice's private key value" });
  const classroomPrivateKey = await matchingPrivate.innerText();
  const ciphertext = page.locator('#open-ciphertext');
  const existingLetter = await ciphertext.inputValue();
  const customRecipient = await recipient.inputValue();
  const previousAlice = await senderPublic.innerText();
  await page.locator('#btn-keygen').click();
  await expect(senderPublic).not.toHaveText(previousAlice);
  await expect(recipient).toHaveValue(customRecipient);
  await expect(ciphertext).toHaveValue(existingLetter);
  await page.locator('#open-privkey').fill(classroomPrivateKey);
  await page.getByRole('button', { name: 'Open with entered key' }).click();
  await expect(page.locator('#open-plaintext')).toHaveText('Classroom round trip to a second generated key');
});

test('Open keeps a classroom draft across tabs and resets to the current seal on request', async ({ page }) => {
  await page.goto('.');
  await page.locator('#btn-keygen').click();
  const message = page.locator('#seal-message');
  const key = page.locator('#open-privkey');
  const ciphertext = page.locator('#open-ciphertext');
  const result = page.locator('#open-result');
  await expect(key).not.toHaveValue('');
  const bobKey = await key.inputValue();

  await message.fill('First classroom letter');
  await page.locator('#btn-seal').click();
  await expect(ciphertext).not.toHaveValue('');
  const firstSeal = await ciphertext.inputValue();
  await page.locator('#btn-open').click();
  await expect(page.locator('#open-plaintext')).toHaveText('First classroom letter');

  await key.fill('');
  await ciphertext.fill(`\n${firstSeal}`);
  await expect(result).toBeHidden();
  await page.getByRole('tab', { name: 'Compare', exact: true }).click();
  await page.getByRole('tab', { name: 'ECIES-style P-256', exact: true }).click();
  await expect(key).toHaveValue('');
  await expect(ciphertext).toHaveValue(`\n${firstSeal}`);

  await message.fill('Second classroom letter');
  await page.locator('#btn-seal').click();
  await expect(page.locator('#seal-output')).toBeVisible();
  await expect(ciphertext).toHaveValue(`\n${firstSeal}`);
  await page.getByRole('button', { name: 'Reset Open fields' }).press('Enter');
  await expect(key).toHaveValue(bobKey);
  await expect(ciphertext).not.toHaveValue(`\n${firstSeal}`);
  await expect(result).toBeHidden();
  await page.locator('#btn-open').click();
  await expect(page.locator('#open-plaintext')).toHaveText('Second classroom letter');

  const scan = await new AxeBuilder({ page })
    .include('#open-privkey').include('#open-ciphertext').include('#btn-open-reset')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('a malformed envelope identifies its own field and a corrected envelope opens', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  await page.locator('#btn-keygen').click();
  const key = page.locator('#open-privkey');
  const envelope = page.locator('#open-ciphertext');
  const open = page.getByRole('button', { name: 'Open with entered key' });
  const result = page.locator('#open-result');
  const message = 'Café 🔒';
  await expect(key).not.toHaveValue('');
  await page.locator('#seal-message').fill(message);
  await page.locator('#btn-seal').click();
  await expect(envelope).not.toHaveValue('');
  const sealed = await envelope.inputValue();
  expect(Buffer.from(sealed, 'base64url').byteLength).toBe(4 + 65 + 12 + Buffer.byteLength(message) + 16);
  await open.press('Enter');
  await expect(result).toContainText(message);

  await envelope.fill('AQ');
  await expect(result).toBeHidden();
  await open.press('Enter');
  await expect(result).toContainText('ECIES payload is too short.');
  await expect(envelope).toBeFocused();
  await expect(envelope).toHaveAttribute('aria-invalid', 'true');
  await expect(envelope).toHaveAccessibleDescription('ECIES payload is too short.');
  await expect(key).not.toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#open-authentication-scope')).toBeHidden();
  const scan = await new AxeBuilder({ page }).include('#open-privkey').include('#open-ciphertext').include('#open-result')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await envelope.fill(sealed);
  await expect(envelope).not.toHaveAttribute('aria-invalid', 'true');
  await expect(result).toBeHidden();
  await open.press('Enter');
  await expect(page.locator('#open-plaintext')).toHaveText(message);
});

test('an unreadable Open private key identifies its own field and a corrected key opens', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  await page.locator('#btn-keygen').press('Enter');
  const key = page.locator('#open-privkey');
  const envelope = page.locator('#open-ciphertext');
  const open = page.getByRole('button', { name: 'Open with entered key' });
  const plaintext = page.locator('#open-plaintext');
  await expect(key).not.toHaveValue('');
  const originalKey = await key.inputValue();
  await page.locator('#seal-message').fill('Classroom letter');
  await page.locator('#btn-seal').press('Enter');
  await expect(envelope).not.toHaveValue('');
  const originalEnvelope = await envelope.inputValue();
  await open.press('Enter');
  await expect(plaintext).toHaveText('Classroom letter');

  await key.fill('AA');
  await open.press('Enter');
  await expect(page.locator('#open-result')).toContainText('Open rejected');
  await expect(key).toBeFocused();
  await expect(key).toHaveAttribute('aria-invalid', 'true');
  const reason = /Private key is truncated or invalid/;
  await expect(plaintext).toHaveText('Private key is truncated or invalid.');
  await expect(key).toHaveAccessibleDescription(/Use classroom keys only.*Private key is truncated or invalid/);
  await expect(envelope).not.toHaveAttribute('aria-invalid');
  await expect(envelope).toHaveValue(originalEnvelope);
  await expect(page.locator('#open-authentication-scope')).toBeHidden();
  const scan = await new AxeBuilder({ page }).include('#open-privkey').include('#open-result')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await key.fill(originalKey);
  await expect(key).not.toHaveAttribute('aria-invalid');
  await expect(key).not.toHaveAccessibleDescription(reason);
  await expect(page.locator('#open-result')).toBeHidden();
  await open.press('Enter');
  await expect(plaintext).toHaveText('Classroom letter');
});

test('regenerating the default recipient retires the previous and pending seals', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  const generate = page.locator('#btn-keygen');
  const recipient = page.locator('#seal-recipient-pk');
  const message = page.locator('#seal-message');
  const ciphertext = page.locator('#open-ciphertext');
  const sealOutput = page.locator('#seal-output');

  await generate.click();
  await expect(recipient).not.toHaveValue('');
  await message.fill('Café 🔒');
  await page.locator('#btn-seal').click();
  await expect(sealOutput).toBeVisible();
  expect(Buffer.from(await ciphertext.inputValue(), 'base64url').length).toBe(107);
  await page.locator('#btn-open').click();
  await expect(page.locator('#open-plaintext')).toHaveText('Café 🔒');

  const oldRecipient = await recipient.inputValue();
  await generate.click();
  await expect(recipient).not.toHaveValue(oldRecipient);
  await expect(sealOutput).toHaveCount(0);
  await expect(ciphertext).toHaveValue('');
  await expect(message).toHaveValue('Café 🔒');

  await page.evaluate(() => {
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    crypto.subtle.encrypt = async (...args) => {
      crypto.subtle.encrypt = encrypt;
      await new Promise<void>(resolve => {
        window.addEventListener('resume-old-seal', () => resolve(), { once: true });
        document.body.dataset.sealPaused = 'true';
      });
      const sealed = await encrypt(...args);
      document.body.dataset.sealPaused = 'false';
      return sealed;
    };
  });
  await page.locator('#btn-seal').click();
  await expect(page.locator('body')).toHaveAttribute('data-seal-paused', 'true');
  const nextRecipient = await recipient.inputValue();
  await generate.click();
  await expect(recipient).not.toHaveValue(nextRecipient);
  await page.evaluate(() => window.dispatchEvent(new Event('resume-old-seal')));
  await expect(page.locator('body')).toHaveAttribute('data-seal-paused', 'false');
  await expect(sealOutput).toHaveCount(0);
  await expect(ciphertext).toHaveValue('');

  await page.locator('#btn-seal').click();
  await expect(sealOutput).toBeVisible();
  await page.locator('#btn-open').click();
  await expect(page.locator('#open-plaintext')).toHaveText('Café 🔒');
});

test('Seal keeps its keyboard focus and name through a failed request and retry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  await page.locator('#btn-keygen').click();
  await expect(page.locator('#seal-recipient-pk')).not.toHaveValue('');
  await page.locator('#seal-message').fill('Classroom café');
  await page.evaluate(() => {
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    crypto.subtle.encrypt = async (...args) => {
      const count = Number(document.body.dataset.sealCalls ?? 0) + 1;
      document.body.dataset.sealCalls = String(count);
      if (count === 1) {
        await new Promise<void>(resolve => {
          document.addEventListener('finish-seal', () => resolve(), { once: true });
        });
        throw new Error('Classroom encryption did not finish');
      }
      return encrypt(...args);
    };
  });
  const seal = page.locator('#btn-seal');
  await seal.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-seal-calls', '1');
  await expect(seal).toBeFocused();
  await expect(seal).toHaveAccessibleName('Seal Letter');
  await expect(seal).toHaveAttribute('aria-busy', 'true');
  await expect(seal).toBeDisabled();
  await page.keyboard.press('Space');
  await expect(page.locator('body')).toHaveAttribute('data-seal-calls', '1');
  await page.evaluate(() => document.dispatchEvent(new Event('finish-seal')));
  await expect(page.locator('#seal-error')).toHaveText('Classroom encryption did not finish');
  await expect(page.locator('#open-ciphertext')).toHaveValue('');
  await expect(seal).toBeFocused();
  await expect(seal).toBeEnabled();
  await page.keyboard.press('Enter');
  await expect(page.locator('#open-ciphertext')).not.toHaveValue('');
  await expect(seal).toBeFocused();
  await expect(page.locator('#status-announcer')).toContainText('Letter sealed');
  await expect(page.locator('body')).toHaveAttribute('data-seal-calls', '2');
  await page.locator('#btn-open').press('Enter');
  await expect(page.locator('#open-plaintext')).toHaveText('Classroom café');
  const scan = await new AxeBuilder({ page }).include('#btn-seal').include('#seal-output')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('Open keeps its keyboard focus and name through a failed request and retry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  await page.locator('#btn-keygen').click();
  await expect(page.locator('#seal-recipient-pk')).not.toHaveValue('');
  await page.locator('#seal-message').fill('Classroom café');
  await page.locator('#btn-seal').click();
  await expect(page.locator('#open-ciphertext')).not.toHaveValue('');
  await page.evaluate(() => {
    const decrypt = crypto.subtle.decrypt.bind(crypto.subtle);
    crypto.subtle.decrypt = async (...args) => {
      const count = Number(document.body.dataset.openCalls ?? 0) + 1;
      document.body.dataset.openCalls = String(count);
      if (count === 1) {
        await new Promise<void>(resolve => {
          document.addEventListener('finish-open', () => resolve(), { once: true });
        });
        throw new Error('Classroom decryption did not finish');
      }
      return decrypt(...args);
    };
  });
  const open = page.locator('#btn-open');
  await open.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-open-calls', '1');
  await expect(open).toBeFocused();
  await expect(open).toHaveAccessibleName('Open with entered key');
  await expect(open).toHaveAttribute('aria-busy', 'true');
  await expect(open).toBeDisabled();
  await expect(page.locator('#open-result')).toBeHidden();
  await page.keyboard.press('Space');
  await expect(page.locator('body')).toHaveAttribute('data-open-calls', '1');

  await page.evaluate(() => document.dispatchEvent(new Event('finish-open')));
  await expect(page.locator('#open-result')).toContainText('Open rejected');
  await expect(page.locator('#status-announcer')).toHaveText('Open did not complete. See the Open result for details.');
  await expect(open).toBeFocused();
  await expect(open).toBeEnabled();
  await page.keyboard.press('Enter');
  await expect(page.locator('#open-plaintext')).toHaveText('Classroom café');
  await expect(page.locator('#status-announcer')).toHaveText('The envelope authenticated under its content key. See the Open result for details.');
  await expect(page.getByRole('region', { name: 'Open result' })).toContainText('Classroom café');
  await expect(page.locator('#open-result')).not.toHaveAttribute('aria-live');
  await page.locator('#open-ciphertext').fill('Revised draft');
  await expect(page.locator('#open-result')).toBeHidden();
  await expect(page.locator('#status-announcer')).toBeEmpty();
  await open.focus();
  await expect(open).toBeFocused();
  await expect(page.locator('body')).toHaveAttribute('data-open-calls', '2');
  const scan = await new AxeBuilder({ page }).include('#btn-open').include('#open-result')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('Seal identifies and focuses missing classroom inputs before a successful retry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  const generate = page.locator('#btn-keygen');
  const recipient = page.locator('#seal-recipient-pk');
  const message = page.locator('#seal-message');
  const seal = page.locator('#btn-seal');
  const ciphertext = page.locator('#open-ciphertext');

  await generate.press('Enter');
  await expect(recipient).not.toHaveValue('');
  const key = await recipient.inputValue();
  await message.fill('Café 🔒');
  await seal.press('Enter');
  await expect(ciphertext).not.toHaveValue('');

  await recipient.fill('');
  await message.fill('');
  await seal.press('Enter');
  await expect(recipient).toBeFocused();
  await expect(recipient).toHaveAttribute('aria-invalid', 'true');
  await expect(recipient).toHaveAccessibleDescription(/Confirm who owns the key.*Enter a recipient public key and a message/);
  await expect(message).toHaveAttribute('aria-invalid', 'true');
  await expect(message).toHaveAccessibleDescription('Enter a recipient public key and a message to seal.');
  await expect(ciphertext).toHaveValue('');

  await recipient.fill(key);
  await expect(recipient).not.toHaveAttribute('aria-invalid');
  await expect(message).not.toHaveAttribute('aria-invalid');
  await expect(page.locator('#seal-error')).toHaveCount(0);
  await expect(page.locator('#status-announcer')).toBeEmpty();
  await seal.press('Enter');
  await expect(message).toBeFocused();
  await expect(message).toHaveAccessibleDescription('Enter a message to seal.');
  await expect(recipient).not.toHaveAttribute('aria-invalid');

  const scan = await new AxeBuilder({ page })
    .include('#seal-recipient-pk').include('#seal-message').include('#seal-error')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await message.fill('Café 🔒');
  await seal.press('Enter');
  await expect(ciphertext).not.toHaveValue('');
  expect(Buffer.from(await ciphertext.inputValue(), 'base64url').length).toBe(107);
  await page.locator('#btn-open').press('Enter');
  await expect(page.locator('#open-plaintext')).toHaveText('Café 🔒');
});
