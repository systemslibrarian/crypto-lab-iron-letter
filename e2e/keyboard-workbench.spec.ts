import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { boot } from "./gate";

test("arrow navigation keeps focus on the selected algorithm tab", async ({ page }) => {
  await boot(page, "dark");
  const tabs = page.getByRole("tablist");
  const rsa2048 = tabs.getByRole("tab", { name: "RSA-2048" });
  await tabs.getByRole("tab", { name: "ECIES-style P-256" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(rsa2048).toHaveAttribute("aria-selected", "true");
  await expect(rsa2048).toBeFocused();
  await page.keyboard.press("ArrowRight");
  const rsa4096 = tabs.getByRole("tab", { name: "RSA-4096" });
  await expect(rsa4096).toHaveAttribute("aria-selected", "true");
  await expect(rsa4096).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('[role="tablist"]')
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(scan.violations).toEqual([]);
});

test("classroom key generation keeps keyboard focus when the result arrives", async ({ page }) => {
  await page.goto(".");
  await expect(page.locator("#self-test-status").getByRole("status")).toContainText("WebCrypto self-check passed");
  const generate = page.locator("#btn-keygen");
  await generate.press("Enter");
  await expect(page.getByRole("region", { name: "Bob's public key value" })).toBeVisible();
  await expect(generate).toBeFocused();
  const recipient = page.locator("#seal-recipient-pk");
  await expect(recipient).toHaveValue(/^[A-Za-z0-9_-]+$/);
});

test("interrupted ECDH sample generation keeps the previous recipient and sample together", async ({ page }) => {
  await page.goto(".");
  await expect(page.locator("#self-test-status").getByRole("status")).toContainText("WebCrypto self-check passed");
  const generate = page.locator("#btn-keygen");
  const bob = page.getByRole("region", { name: "Bob's public key value" });
  const aliceSecret = page.getByRole("region", { name: "Shared secret Alice derived, 32 bytes as hex" });
  const bobSecret = page.getByRole("region", { name: "Shared secret Bob derived, 32 bytes as hex" });
  await generate.press("Enter");
  await expect(bobSecret).toHaveText(/^[0-9a-f]{64}$/);
  const previousBob = await bob.innerText();
  const previousSample = await bobSecret.innerText();
  await expect(aliceSecret).toHaveText(previousSample);

  await page.evaluate(() => {
    const derive = crypto.subtle.deriveBits.bind(crypto.subtle);
    crypto.subtle.deriveBits = () => {
      crypto.subtle.deriveBits = derive;
      return Promise.reject(new DOMException("Classroom derivation interrupted", "OperationError"));
    };
  });
  await generate.press("Enter");
  const feedback = page.locator("#keygen-error");
  await expect(feedback).toContainText("The previous keys and ECDH sample are still active. Try again.");
  await expect(page.locator("#status-announcer")).toContainText("Could not generate the classroom keypairs");
  await expect(bob).toHaveText(previousBob);
  await expect(bobSecret).toHaveText(previousSample);
  await expect(generate).toBeFocused();
  const scan = await new AxeBuilder({ page }).include("#keygen-error")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(scan.violations).toEqual([]);

  await generate.press("Enter");
  await expect(bob).not.toHaveText(previousBob);
  await expect(bobSecret).not.toHaveText(previousSample);
  await expect(aliceSecret).toHaveText(await bobSecret.innerText());
  await expect(feedback).toHaveCount(0);
  await expect(generate).toBeFocused();
});
