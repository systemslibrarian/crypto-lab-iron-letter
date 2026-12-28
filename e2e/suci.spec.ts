import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("5G controls preserve focus on ordinary changes and identify invalid subscriber digits", async ({ page }) => {
  await page.goto("./");
  await page.getByRole("tab", { name: "5G identity" }).click();
  const situation = page.getByLabel("Situation");
  const generate = page.getByRole("button", { name: "Generate and send" });
  const digits = page.locator("#suci-msin");
  const output = page.locator("#suci-fields-output");

  await generate.press("Enter");
  await expect(page.locator("#suci-last-run")).toContainText("Home network recovered MSIN: 001002086");
  await expect(generate).toBeFocused();

  await situation.focus();
  await situation.selectOption("null");
  await expect(situation).toBeFocused();
  await expect(output).toHaveText("Generate to see the actual bytes.");
  await expect(page.getByRole("checkbox", { name: /Change one encrypted bit/ })).toBeDisabled();
  await digits.fill("1234567890");
  await generate.press("Enter");
  await expect(page.locator("#suci-error")).toBeVisible();
  await expect(output).toHaveText("No scheme output generated.");
  await expect(digits).toBeFocused();
  await expect(digits).toHaveAttribute("aria-invalid", "true");
  await expect(digits).toHaveAccessibleDescription(/at most 15 digits.*1–9 decimal subscriber digits/);
  await expect(page.locator("#suci-last-run")).toHaveCount(0);
  const audit = await new AxeBuilder({ page }).include("section[aria-labelledby=suci-title]")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(audit.violations).toEqual([]);
  await digits.fill("7");
  await expect(digits).not.toHaveAttribute("aria-invalid");
  await expect(digits).toHaveAttribute("aria-describedby", "suci-msin-limit");
  await generate.press("Enter");
  await expect(output).toHaveText("f7");
  await expect(generate).toBeFocused();
  await expect(page.getByText(/fresh ephemeral key gives each new encryption/)).toContainText("Replay protection and legacy-network fallback");
});

test("the 274012 example enforces the complete IMSI length in both modes", async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 812 });
  await page.goto("./");
  await page.getByRole("tab", { name: "5G identity" }).click();
  const digits = page.locator("#suci-msin");
  const output = page.locator("#suci-fields-output");
  const generate = page.getByRole("button", { name: "Generate and send" });
  await expect(digits).toHaveAccessibleDescription(/1–9 digits.*at most 15 digits/);
  await expect(page.getByText("IMSI — clear", { exact: true })).toBeVisible();
  await expect(page.getByText(/Profile A relies on X25519/)).toContainText("no post-quantum confidentiality guarantee");
  await digits.fill("123456789");
  await generate.press("Enter");
  await expect(output).toHaveText(/^[0-9a-f]{90}$/);
  await expect(page.locator("#suci-output-size")).toHaveText("Scheme output: 45 bytes (32-byte ephemeral public key, 5 encrypted MSIN bytes, 8-byte MAC). The clear fields above are separate.");
  await expect(page.locator("#suci-last-run")).toContainText("123456789");
  await digits.fill("1234567890");
  await expect(page.locator("#suci-output-size")).toHaveCount(0);
  await generate.press("Enter");
  await expect(page.locator("#suci-error")).toHaveText(/1–9 decimal subscriber digits/);
  await expect(page.locator("#suci-last-run")).toHaveCount(0);
  await expect(digits).toHaveValue("1234567890");

  await page.getByLabel("Situation").selectOption("null");
  await generate.press("Enter");
  await expect(page.locator("#suci-error")).toBeVisible();
  await digits.fill("123456789");
  await generate.press("Enter");
  await expect(output).toHaveText("21436587f9");
  await expect(page.locator("#suci-output-size")).toHaveText("Scheme output: 5 packed MSIN bytes in the clear. The clear fields above are separate.");
  await digits.fill("7");
  await generate.press("Enter");
  await expect(output).toHaveText("f7");
  await expect(page.locator("#suci-output-size")).toHaveText("Scheme output: 1 packed MSIN byte in the clear. The clear fields above are separate.");
  const results = await new AxeBuilder({ page }).include("section[aria-labelledby=suci-title]")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(results.violations).toEqual([]);
});

test("editing subscriber digits retires an in-flight Profile A result", async ({ page }) => {
  await page.goto("./");
  await page.getByRole("tab", { name: "5G identity" }).click();
  await expect(page.getByText("Running WebCrypto self-check...")).toHaveCount(0);
  const generate = page.getByRole("button", { name: "Generate and send" });
  const result = page.locator("#suci-last-run");
  const output = page.locator("#suci-fields-output");
  await generate.click();
  await expect(result).toContainText("Home network recovered MSIN: 001002086");
  await page.evaluate(() => {
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    crypto.subtle.encrypt = async (...args) => {
      if (typeof args[0] !== "string" && args[0].name === "AES-CTR") {
        crypto.subtle.encrypt = encrypt;
        document.documentElement.dataset.profileAWaiting = "true";
        await new Promise<void>((resolve) => {
          window.addEventListener("continue-profile-a", () => resolve(), { once: true });
        });
      }
      return encrypt(...args);
    };
  });

  await generate.click();
  await expect(page.locator("html")).toHaveAttribute("data-profile-a-waiting", "true");
  await expect(result).toHaveCount(0);
  await expect(output).toHaveText("Generating a new scheme output…");
  await page.getByRole("tab", { name: "Compare" }).click();
  await page.getByRole("tab", { name: "5G identity" }).click();
  await expect(generate).toHaveAttribute("aria-busy", "true");
  await expect(result).toHaveCount(0);
  await expect(output).toHaveText("Generating a new scheme output…");
  await page.locator("#suci-msin").fill("1234567");
  await page.evaluate(() => window.dispatchEvent(new Event("continue-profile-a")));
  await expect(generate).toBeEnabled();
  await expect(result).toHaveCount(0);
  await expect(output).toHaveText("Generate to see the actual bytes.");
  await generate.click();
  await expect(result).toContainText("Home network recovered MSIN: 1234567");
});

test("5G identity exhibit creates fresh Profile A outputs and shows null and tamper limits", async ({ page }) => {
  await page.goto("./");
  await page.getByRole("tab", { name: "5G identity" }).click();
  await page.getByRole("button", { name: "Generate and send" }).click();
  await expect(page.locator("#suci-last-run")).toContainText("Home network recovered MSIN: 001002086");
  const first = await page.locator(".suci-fields dd").last().innerText();
  await page.getByRole("button", { name: "Generate and send" }).click();
  const second = await page.locator(".suci-fields dd").last().innerText();
  expect(second).not.toBe(first);

  await page.getByRole("checkbox", { name: /Change one encrypted bit/ }).check();
  await page.getByRole("button", { name: "Generate and send" }).click();
  await expect(page.getByText(/MAC check failed; altered output rejected/)).toBeVisible();

  await page.getByLabel("Situation").selectOption("null");
  await page.getByRole("button", { name: "Generate and send" }).click();
  await expect(page.getByText(/A nearby observer can read the subscriber digits/)).toBeVisible();
  await expect(page.locator(".suci-fields dd").last()).toHaveText("00012080f6");
  await page.getByLabel("Situation").selectOption("emergency");
  await expect(page.getByText(/when the phone receives an Identity Request/)).toBeVisible();
  await expect(page.getByRole("link", { name: /ETSI TS 133 501 V19.7.0/ })).toHaveAttribute("href", /ts_133501v190700p\.pdf$/);
});

test("5G identity exhibit remains accessible at narrow width", async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 812 });
  await page.goto("./");
  await page.getByRole("tab", { name: "5G identity" }).click();
  await page.getByRole("button", { name: "Generate and send" }).click();
  await expect(page.locator("#suci-last-run")).toContainText("Home network recovered MSIN: 001002086");
  const ephemeral = page.locator("#suci-ephemeral-key");
  const firstKey = (await ephemeral.textContent())!;
  expect(firstKey).toMatch(/^[a-f0-9]{64}$/i);
  await page.getByRole("button", { name: "Generate and send" }).click();
  await expect(page.locator("#suci-last-run")).toContainText("Home network recovered MSIN: 001002086");
  await expect(ephemeral).toHaveText(/^[a-f0-9]{64}$/i);
  await expect(ephemeral).not.toHaveText(firstKey);
  await expect(page.locator("#suci-last-run")).toContainText(
    "Subscriber and serving-network authentication are separate protocol checks.",
  );
  await expect(page.getByRole("link", { name: /Basin et al/ })).toHaveAttribute(
    "href", "https://people.inf.ethz.ch/rsasse/pub/5G-CCS18.pdf#page=3",
  );
  await expect(page.getByText(/Radio unlinkability also depends on the wider protocol/)).toBeVisible();
  await expect(page.getByText(/274012 .* — clear/)).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(results.violations).toEqual([]);
  const horizontalOverflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
  expect(horizontalOverflow).toBe(false);
});
