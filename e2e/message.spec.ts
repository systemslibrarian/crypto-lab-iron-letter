import { constants, createCipheriv, createPublicKey, publicEncrypt, randomBytes } from "node:crypto";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

for (const tab of ["ecies", "rsa2048", "rsa4096"]) {
  test(`${tab} opens the exact text Alice sealed for Bob`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 850 });
    await page.goto(".");
    await expect(page.getByText("WebCrypto self-check passed")).toBeVisible();
    await page.locator(`[data-tab="${tab}"]`).click();
    await page.locator("#btn-keygen").click();
    const recipient = page.locator("#seal-recipient-pk");
    await expect(recipient).not.toHaveValue("", { timeout: 30_000 });
    const message = "\uFEFF  Hello, Bob!\n  📚  ";
    await page.locator("#seal-message").fill(message);
    await page.locator("#btn-seal").click();
    const encoded = page.locator("#open-ciphertext");
    await expect(encoded).not.toHaveValue("");
    const envelope = Buffer.from(await encoded.inputValue(), "base64url");
    const segments = tab === "ecies" ? [4, 65, 12] : [tab === "rsa2048" ? 256 : 512, 12];
    segments.push(Buffer.byteLength(message) + 16);
    expect(envelope.length).toBe(segments.reduce((sum, bytes) => sum + bytes, 0));
    const strip = page.locator(".byte-strip");
    const widths = await strip.locator(".byte-seg").evaluateAll((items) => {
      const stripWidth = items[0]!.parentElement!.clientWidth;
      return items.map((item) => item.getBoundingClientRect().width / stripWidth);
    });
    expect(widths).toHaveLength(segments.length);
    for (const [index, bytes] of segments.entries()) {
      expect(widths[index]).toBeCloseTo(bytes / envelope.length, 2);
    }
    if (tab === "ecies") {
      expect(envelope.subarray(0, 4)).toEqual(Buffer.from("494c0201", "hex"));
      const caption = "ECIES envelope byte layout: version and suite header";
      await expect(page.getByRole("group", { name: new RegExp(caption) })).toBeVisible();
      const scan = await new AxeBuilder({ page }).include(`[aria-label^="${caption}"]`)
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
      expect(scan.violations).toEqual([]);
    }
    await page.locator("#btn-open").click();
    const plaintext = page.locator("#open-plaintext");
    await expect(plaintext).toBeVisible();
    expect(await plaintext.textContent()).toBe(message);
    await expect(plaintext).toHaveCSS("white-space", "pre-wrap");
    const scope = page.locator("#open-authentication-scope");
    await expect(scope).toBeVisible();
    await expect(scope).toContainText("The AES-GCM tag verified with this letter’s content key.");
    await expect(scope).toContainText("Anyone with the recipient’s public key can seal a letter.");
    await expect(scope).toContainText("a verified signature tied to the sender’s identity");
    const resultScan = await new AxeBuilder({ page }).include("#open-result")
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
    expect(resultScan.violations).toEqual([]);

    await encoded.fill("");
    await expect(scope).toBeHidden();
    await page.locator("#btn-open").click();
    await expect(page.locator("#open-result")).toContainText("Open rejected");
    await expect(scope).toBeHidden();
  });
}

test("ordinary imported envelopes distinguish authenticated bytes from UTF-8 text", async ({ page }) => {
  await page.goto(".");
  await expect(page.getByText("WebCrypto self-check passed")).toBeVisible();
  await page.locator('[data-tab="rsa2048"]').click();
  await page.locator("#btn-keygen").press("Enter");
  const recipient = page.locator("#seal-recipient-pk");
  await expect(recipient).not.toHaveValue("", { timeout: 30_000 });
  const key = createPublicKey({ key: Buffer.from(await recipient.inputValue(), "base64url"), format: "der", type: "spki" });
  const input = page.locator("#open-ciphertext");
  const result = page.locator("#open-result");
  for (const [bytes, expected] of [
    [Buffer.alloc(0), "This authenticated message contains 0 plaintext bytes."],
    [Buffer.from([0x41, 0xff, 0x42]), "The tag verified for 3 plaintext bytes. These bytes cannot be displayed as UTF-8 text."],
    [Buffer.from("A� B"), "A� B"],
  ] as const) {
    const contentKey = randomBytes(32);
    const iv = randomBytes(12);
    const wrapped = publicEncrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, contentKey);
    const cipher = createCipheriv("aes-256-gcm", contentKey, iv);
    const envelope = Buffer.concat([wrapped, iv, cipher.update(bytes), cipher.final(), cipher.getAuthTag()]);
    expect(envelope.length).toBe(256 + 12 + bytes.length + 16);
    await input.fill(envelope.toString("base64url"));
    await expect(result).toBeHidden();
    await page.locator("#btn-open").press("Enter");
    await expect(page.locator("#open-plaintext")).toHaveText(expected);
    await expect(page.locator("#open-authentication-scope")).toBeVisible();
  }
  const scan = await new AxeBuilder({ page }).include("#open-result")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(scan.violations).toEqual([]);
});
