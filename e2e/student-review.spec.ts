import { knownAnswerVectors } from "../src/__tests__/fixtures";
import { createPublicKey } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the public-key controls explain their actual encodings', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('#btn-keygen').click();
  const bobKey = page.getByRole('region', { name: "Bob's public key value" });
  await expect(bobKey).toBeVisible();
  const point = Buffer.from((await bobKey.innerText()).trim(), 'base64url');
  expect(point).toHaveLength(65);
  expect(point[0]).toBe(0x04);
  const pointTerm = bobKey.locator('..').getByRole('note').first();
  await pointTerm.focus();
  await expect(pointTerm).toBeFocused();
  await expect(pointTerm).toHaveAccessibleDescription(/raw P-256 encoding.*65 bytes.*32-byte x and y/);
  await expect(page.locator('label[for="seal-recipient-pk"]')).toContainText('uncompressed point');
  const scan = await new AxeBuilder({ page }).include('#seal-recipient-pk').include('label[for="seal-recipient-pk"]').analyze();
  expect(scan.violations).toEqual([]);

  await page.locator('[data-tab="rsa2048"]').click();
  await page.locator('#btn-keygen').click();
  await expect(bobKey).toBeVisible({ timeout: 20_000 });
  const der = Buffer.from((await bobKey.innerText()).trim(), 'base64url');
  const rsa = createPublicKey({ key: der, format: 'der', type: 'spki' });
  expect(rsa.asymmetricKeyDetails?.modulusLength).toBe(2048);
  await expect(bobKey.locator('..').getByRole('note').first()).toHaveAccessibleDescription(/SubjectPublicKeyInfo/);
  await expect(page.locator('label[for="seal-recipient-pk"]')).toContainText('SPKI');
});

test('the boot self-check leaves an open lesson dialog in place', async ({ page }) => {
  await page.addInitScript(() => {
    const ready = new Promise<void>(resolve => {
      window.addEventListener('finish-self-check', () => resolve(), { once: true });
    });
    crypto.subtle.generateKey = new Proxy(crypto.subtle.generateKey, {
      async apply(target, receiver, args) {
        await ready;
        return Reflect.apply(target, receiver, args);
      },
    });
  });
  await page.goto('.');
  await page.locator('#btn-how').click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  await page.evaluate(() => window.dispatchEvent(new Event('finish-self-check')));
  await expect(page.locator('#self-test-status [role="status"]')).toHaveText(
    'WebCrypto self-check passed: P-256 and RSA-2048 round trips with fresh test keys.',
  );
  await expect(dialog).toBeVisible();
  await expect(page.locator('#btn-close-modal')).toBeFocused();
});

test('student review: the P-256 envelope is a local profile', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await expect(page.locator('.cl-hero-why-text')).toContainText('Handshake latency also depends on the protocol, implementation and network');
  await page.locator('#btn-how').click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('Iron Letter ECIES-style P-256 profile');
  await expect(dialog).toContainText('P-256 and 3,072-bit RSA');
  await expect(dialog).toContainText('65 bytes in uncompressed form');
  await expect(dialog).toContainText('SPKI encoding');
  await expect(dialog).toContainText('32 zero salt bytes');
  await expect(dialog).toContainText('12-byte random IV, 16-byte tag, empty associated data');
  await expect(dialog).toContainText('Never repeat a GCM nonce with the same key');
  await expect(dialog).toContainText('browser memory erasure is outside what this demo can verify');
  await expect(dialog).toContainText('header 49 4c 02 01');
  await expect(dialog).toContainText('header ‖ ephemeral public key ‖ recipient public key');
  await expect(dialog).toContainText('Earlier unversioned envelopes are unsupported');
  const result = await new AxeBuilder({ page }).include('[role="dialog"]')
    .withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('student review: rejected operations retire prior results', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('#btn-keygen').click();
  await expect(page.locator('#seal-recipient-pk')).not.toHaveValue('');
  const ephemeral = page.locator('.gloss-term[title^="A fresh keypair used for one seal"]').first();
  await expect(ephemeral).toHaveAccessibleDescription(/no guarantee that the browser erases the key material/);
  await page.locator('#seal-message').fill('Library notice');
  await page.locator('#btn-seal').click();
  const ciphertext = page.locator('#open-ciphertext');
  const result = page.locator('#open-result');
  await expect(ciphertext).not.toHaveValue('');
  await page.locator('#btn-open').click();
  await expect(result).toContainText('Library notice');

  await ciphertext.fill(knownAnswerVectors.ecies.ciphertext);
  await page.locator('#btn-open').click();
  await expect(result).toContainText('Earlier unversioned Iron Letter envelopes are unsupported');
  await expect(result).not.toContainText('Library notice');

  await ciphertext.fill('');
  await expect(result).toBeHidden();
  await page.locator('#btn-open').click();
  await expect(result).toContainText('Open rejected');
  await expect(result).not.toContainText('Library notice');
  await expect(ciphertext).toBeFocused();
  await expect(ciphertext).toHaveAttribute('aria-invalid', 'true');
  await expect(ciphertext).toHaveAccessibleDescription('Enter a sealed envelope to open.');
  await expect(page.locator('#open-privkey')).not.toHaveAttribute('aria-invalid');

  await page.locator('#seal-message').fill('');
  await page.locator('#btn-seal').click();
  const error = page.getByRole('alert');
  await expect(error).toHaveText('Enter a message to seal.');
  await expect(page.locator('#seal-message')).toBeFocused();
  await expect(page.locator('#seal-message')).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#seal-message')).toHaveAccessibleDescription('Enter a message to seal.');
  await expect(page.locator('#seal-recipient-pk')).not.toHaveAttribute('aria-invalid');
  await expect(page.locator('#btn-copy-ct')).toHaveCount(0);
  await expect(ciphertext).toHaveValue('');
  await expect(result).toBeHidden();
  const scan = await new AxeBuilder({ page }).include('[role="alert"]')
    .withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('Open preserves guidance until every missing field is filled', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const key = page.locator('#open-privkey');
  const envelope = page.locator('#open-ciphertext');
  const open = page.getByRole('button', { name: 'Open with entered key' });
  await open.press('Enter');
  await expect(key).toBeFocused();
  await expect(key).toHaveAccessibleDescription(/Use classroom keys only.*Enter a private key and a sealed envelope to open/);
  await expect(envelope).toHaveAttribute('aria-invalid', 'true');
  await expect(envelope).toHaveAccessibleDescription('Enter a private key and a sealed envelope to open.');

  await envelope.fill('fictional envelope placeholder');
  await expect(key).toHaveAttribute('aria-invalid', 'true');
  await expect(key).toHaveAccessibleDescription(/Enter a private key to open this envelope/);
  await expect(envelope).not.toHaveAttribute('aria-invalid');
  const scan = await new AxeBuilder({ page }).include('#open-privkey').include('#open-result')
    .withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await key.fill('fictional key placeholder');
  await expect(key).not.toHaveAttribute('aria-invalid');
  await expect(key).toHaveAccessibleDescription(/^Use classroom keys only/);
  await expect(page.locator('#open-result')).toBeHidden();
});

test('Eve checks only the current envelope and distinguishes parse errors from decryption', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  await page.locator('#btn-keygen').click();
  await expect(page.locator('#seal-recipient-pk')).not.toHaveValue('');
  await page.locator('#seal-message').fill('Classroom letter for Bob');
  await page.locator('#btn-seal').click();
  const ciphertext = page.locator('#open-ciphertext');
  await expect(ciphertext).not.toHaveValue('');
  const valid = await ciphertext.inputValue();
  const eve = page.locator('#btn-open-wrong');
  const result = page.locator('#open-result');

  await ciphertext.fill('');
  await eve.click();
  await expect(result).toContainText('no check');
  await ciphertext.fill('AA');
  await eve.click();
  await expect(result).toContainText('Envelope rejected before decryption.');
  await expect(result).not.toContainText('tag check failed');

  await ciphertext.fill(valid);
  await eve.click();
  await expect(result).toContainText("Eve's key could not open this envelope.");

  await page.evaluate(() => {
    const decrypt = crypto.subtle.decrypt;
    crypto.subtle.decrypt = async (...args) => {
      crypto.subtle.decrypt = decrypt;
      const resumed = new Promise<void>(resolve => {
        window.addEventListener('finish-eve-check', () => resolve(), { once: true });
        document.body.dataset.pendingEveCheck = 'yes';
      });
      await resumed;
      return decrypt.apply(crypto.subtle, args);
    };
  });
  await eve.click();
  await expect(page.locator('body')).toHaveAttribute('data-pending-eve-check', 'yes');
  await expect(result).toBeHidden();
  await page.getByRole('button', { name: 'Open with entered key' }).click();
  await expect(result).toContainText('Classroom letter for Bob');
  await page.evaluate(() => window.dispatchEvent(new Event('finish-eve-check')));
  await expect(eve).toBeEnabled();
  await expect(result).toContainText('Classroom letter for Bob');

  const scan = await new AxeBuilder({ page }).include('#open-result')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('student review: the signature glossary separates verification and identity', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await expect(page.getByText('WebCrypto self-check passed')).toBeVisible();
  const term = page.locator('.gloss-term[aria-describedby^="gloss-ecdsa-"]');
  await term.focus();
  await expect(term).toBeFocused();
  await expect(term).toHaveAccessibleDescription(/Verification checks the signed bytes against a particular public key/);
  await expect(term).toHaveAccessibleDescription(/trusted binding between that verification key and the signer/);
  await expect(term).toHaveAttribute('title', /trusted binding/);
  const region = page.locator('section').filter({ has: term });
  await expect(region).toContainText('fingerprint comparison over an authenticated channel');
  const report = await new AxeBuilder({ page }).include('.gloss-term[aria-describedby^="gloss-ecdsa-"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(report.violations).toEqual([]);
});

test('student review: RSA workbench keeps imported key sizes in their own tabs', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto('./');
  await page.getByRole('tab', { name: 'RSA-4096' }).click();
  await expect(page.locator('#tabpanel')).toContainText('the AES content key that decrypts the letter');
  await page.locator('#seal-recipient-pk').fill(knownAnswerVectors.rsa2048.publicKeyB64);
  await page.locator('#seal-message').fill('Library notice');
  await page.locator('#btn-seal').click();
  await expect(page.locator('#seal-error')).toContainText('Select RSA-2048 or enter an RSA-4096 recipient public key.', { timeout: 3000 });
  await expect(page.locator('#seal-output')).toHaveCount(0);

  await page.locator('#open-privkey').fill(knownAnswerVectors.rsa2048.privateKeyB64);
  await page.locator('#open-ciphertext').fill(knownAnswerVectors.rsa4096.ciphertext);
  await page.locator('#btn-open').click();
  await expect(page.locator('#open-result')).toContainText('Select RSA-2048 or enter an RSA-4096 private key.');

  await page.getByRole('tab', { name: 'RSA-2048' }).click();
  await page.locator('#seal-recipient-pk').fill(knownAnswerVectors.rsa2048.publicKeyB64);
  await page.locator('#seal-message').fill('Library notice 📚');
  await page.locator('#btn-seal').click();
  const layout = page.getByRole('group', { name: 'RSA hybrid envelope byte layout: wrapped AES key, IV, ciphertext and tag' });
  await expect(layout).toContainText(/Wrapped AES key — 256 bytes/);
  await expect(layout).toContainText(/IV \/ nonce — 12 bytes/);
  await expect(layout).toContainText(/Ciphertext \+ tag — 35 bytes/);
  await page.locator('#open-privkey').fill(knownAnswerVectors.rsa2048.privateKeyB64);
  await page.locator('#btn-open').click();
  await expect(page.locator('#open-result')).toContainText('Library notice 📚');
  expect(errors).toEqual([]);

  await page.locator('#btn-how').click();
  const dialog = page.getByRole('dialog');
  await expect(page.locator('meta[name="description"]')).toHaveAttribute('content', /AES content key/);
  await expect(dialog).toContainText('The sender also has the content key during sealing.');
  await expect(dialog).toContainText('Anyone who obtains that key can open the');
  await expect(dialog).toContainText('MGF1-SHA-256');
  await expect(dialog).toContainText('empty label');
  await expect(dialog).toContainText('65537');
  await expect(dialog).toContainText("Evaluating the browser's random generator requires separate evidence.");
  await expect(dialog.locator('.gloss-term[aria-describedby^="gloss-oaep-"]'))
    .toHaveAccessibleDescription(/randomized encoding.*wrap a fresh AES key/);
  const report = await new AxeBuilder({ page }).include('[role="dialog"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(report.violations).toEqual([]);
});
