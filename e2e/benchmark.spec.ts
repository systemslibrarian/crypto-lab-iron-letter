import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test("the comparison identifies the exported key formats and missing measurements", async ({ page }) => {
  await page.goto(".");
  await page.locator("#btn-keygen").click();
  await expect(page.locator("#seal-recipient-pk")).not.toHaveValue("");
  await page.locator('[data-tab="compare"]').click();
  await expect(page.locator('#benchmark-source')).toContainText('may use different plaintext lengths');

  const strengthExplanation = page.getByText('These approximate classical strengths', { exact: false });
  await expect(strengthExplanation).toBeVisible();
  await expect(strengthExplanation).toContainText(/2\s*128\s*possible values/);
  await expect(strengthExplanation).toContainText(/2\s*127\s*guesses on average/);
  await expect(strengthExplanation.getByRole('link')).toHaveAttribute(
    'href', 'https://doi.org/10.6028/NIST.SP.800-57pt1r5',
  );

  await expect(page.getByText("Compare the encodings:").locator("..")).toContainText(
    /65-byte uncompressed point.*SPKI DER/,
  );
  await expect(page.getByRole("img", { name: "ECIES P-256: 65 bytes" })).toBeVisible();
  await expect(page.getByRole("img", { name: "RSA-2048: size not measured" })).toHaveText(/—/);
  await expect(page.getByRole("img", { name: "RSA-4096: size not measured" })).toHaveText(/—/);
});

test("the benchmark reports its own samples and preserves the learner's letter", async ({ page }) => {
  test.setTimeout(90_000);
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto(".");
  await expect(page.getByText("WebCrypto self-check passed")).toBeVisible();
  await expect(page.locator('meta[name="twitter:description"]')).toHaveAttribute("content", /classroom keys.*can export/);
  await page.locator("#btn-keygen").click();
  const alice = page.getByRole("region", { name: "Alice's public key value" });
  await expect(alice).toBeVisible();
  const aliceKey = await alice.textContent();
  await page.locator("#seal-message").fill("An ordinary classroom letter");
  await page.locator("#btn-seal").click();
  const openInput = page.locator("#open-ciphertext");
  await expect(openInput).not.toHaveValue("");
  const envelope = await openInput.inputValue();

  await page.locator('[data-tab="compare"]').click();
  const benchmark = page.locator("#btn-benchmark");
  await benchmark.press("Enter");
  await expect(benchmark).toBeFocused();
  await expect(page.locator("#benchmark-source")).toContainText("completed benchmark run", { timeout: 60_000 });
  await expect(benchmark).toBeFocused();

  await page.locator('[data-tab="ecies"]').click();
  await expect(alice).toHaveText(aliceKey!);
  await expect(openInput).toHaveValue(envelope);
  await page.locator("#btn-open").click();
  await expect(page.locator("#open-plaintext")).toHaveText("An ordinary classroom letter");
  await page.locator("summary").filter({ hasText: "Reveal private key" }).click();
  await expect(page.getByText("This exportable classroom key is held in the browser.", { exact: false })).toBeVisible();

  await page.locator('[data-tab="compare"]').click();
  await expect(page.locator("#benchmark-source")).toContainText("completed benchmark run");
  await expect(page.getByText(/70 plaintext bytes/)).toContainText('Open repeats the last envelope sealed by that algorithm');
  const envelopeSizes = page.getByRole('row').filter({ hasText: 'Binary envelope size' });
  const plaintextBytes = Buffer.byteLength('Iron Letter benchmark — the quick brown fox jumps over the lazy dog.');
  await expect(envelopeSizes.getByRole('cell')).toHaveText([
    'Binary envelope size', `${plaintextBytes + 4 + 65 + 12 + 16} B`,
    `${plaintextBytes + 2048 / 8 + 12 + 16} B`, `${plaintextBytes + 4096 / 8 + 12 + 16} B`,
  ]);
  const workbenchBytes = Buffer.from(envelope, 'base64url').byteLength;
  expect(workbenchBytes).toBe(Buffer.byteLength('An ordinary classroom letter') + 4 + 65 + 12 + 16);
  expect(envelope.length).toBeGreaterThan(workbenchBytes);
  const strength = page.getByRole("row").filter({ hasText: "Classical strength" });
  await expect(strength.getByRole("cell")).toHaveText([
    "Classical strength", "~128 bits", "~112 bits", "128–192-bit reference bracket",
  ]);
  await expect(page.getByRole("link", { name: "NIST SP 800-57 Part 1 Rev. 5, Table 2" })).toHaveAttribute(
    "href", "https://doi.org/10.6028/NIST.SP.800-57pt1r5",
  );
  for (const operation of ["Seal", "Open"]) {
    const row = page.getByRole("row").filter({ hasText: `${operation} time (median, min–max)` });
    const values = await row.getByRole("cell").allTextContents();
    expect(values).toHaveLength(4);
    for (const value of values.slice(1)) {
      const fields = /^(\d+\.\d+) ms \((\d+\.\d+)–(\d+\.\d+) ms\)$/.exec(value);
      expect(fields).not.toBeNull();
      const [median, min, max] = fields!.slice(1).map(Number);
      expect(min).toBeLessThanOrEqual(median);
      expect(median).toBeLessThanOrEqual(max);
    }
  }
  const result = await new AxeBuilder({ page }).include("#tabpanel")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(result.violations).toEqual([]);

});

test("the running benchmark labels measurements from the workbench", async ({ page }) => {
  await page.goto(".");
  await expect(page.getByText("WebCrypto self-check passed")).toBeVisible();
  await page.locator("#btn-keygen").click();
  await expect(page.locator("#seal-recipient-pk")).not.toHaveValue("");
  await page.locator('[data-tab="compare"]').click();

  await page.evaluate(() => {
    const original = crypto.subtle.generateKey;
    const control = window as Window & { finishBenchmarkTest?: () => void };
    crypto.subtle.generateKey = () => new Promise((_resolve, reject) => {
      control.finishBenchmarkTest = () => {
        crypto.subtle.generateKey = original;
        reject(new DOMException("Ordinary benchmark interruption", "OperationError"));
      };
    });
  });
  await page.locator("#btn-benchmark").press("Enter");
  const status = page.locator("#benchmark-source");
  await expect(status).toContainText("This table shows workbench measurements while the benchmark runs.");
  await expect(page.getByRole("region", { name: "Algorithm comparison table" })).toBeVisible();
  await page.evaluate(() => {
    (window as Window & { finishBenchmarkTest: () => void }).finishBenchmarkTest();
  });
  await expect(status).toContainText("Benchmark did not finish. Workbench measurements may use different plaintext lengths.");
  await expect(page.locator("#btn-benchmark")).toBeFocused();
});
