import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import jsQR from "jsqr";

for (const algorithm of ["ecies", "rsa2048", "rsa4096"] as const) {
  test(`the ${algorithm} QR encodes the public share URL and survives a tab change`, async ({ page }) => {
    test.setTimeout(60_000);
    await page.setViewportSize({ width: 390, height: 850 });
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
    const errors: string[] = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto("./");
    await page.locator(`[data-tab="${algorithm}"]`).click();
    await page.locator("#btn-keygen").click();
    const key = page.getByRole("region", { name: "Alice's public key value" });
    await expect(key).toBeVisible({ timeout: 25_000 });

    const toggle = page.getByRole("button", { name: "QR Code" });
    const image = page.getByRole("img", { name: "QR code encoding the share URL for this public key" });
    await toggle.press("Enter");
    await expect(toggle).toHaveAttribute("aria-expanded", "true");
    await expect(image).toBeVisible();

    await page.locator('[data-tab="compare"]').click();
    await page.locator(`[data-tab="${algorithm}"]`).click();
    await expect(toggle).toHaveAttribute("aria-expanded", "true");
    await expect(image).toBeVisible();
    await page.getByRole("button", { name: "Copy share URL" }).click();

    const raster = await image.evaluate(async element => {
      const img = new Image();
      const svg = new XMLSerializer().serializeToString(element);
      img.src = "data:image/svg+xml," + encodeURIComponent(svg);
      await img.decode();
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = img.height;
      const context = canvas.getContext("2d")!;
      context.drawImage(img, 0, 0);
      return { width: img.width, height: img.height, bytes: Array.from(context.getImageData(0, 0, img.width, img.height).data) };
    });
    const decoded = jsQR(Uint8ClampedArray.from(raster.bytes), raster.width, raster.height, { inversionAttempts: "dontInvert" });
    expect(decoded?.data).toBe(await page.evaluate(() => navigator.clipboard.readText()));
    const shareUrl = new URL(decoded!.data);
    expect([...shareUrl.searchParams]).toEqual([["pk", (await key.innerText()).trim()], ["algo", algorithm]]);
    await expect(toggle).toHaveAccessibleDescription(/Alice’s public key and the selected algorithm/);

    const sharedPage = await page.context().newPage();
    await sharedPage.goto(shareUrl.href);
    const recipient = sharedPage.locator("#seal-recipient-pk");
    await expect(recipient).toHaveValue(shareUrl.searchParams.get("pk")!);
    await expect(recipient).toHaveAccessibleDescription(/share link can fill in a different key.*confirm who owns/i);
    await sharedPage.locator("#btn-keygen").click();
    const localBob = sharedPage.getByRole("region", { name: "Bob's public key value" });
    await expect(localBob).toBeVisible({ timeout: 25_000 });
    expect((await localBob.innerText()).trim()).not.toBe(shareUrl.searchParams.get("pk"));
    await expect(recipient).toHaveValue(shareUrl.searchParams.get("pk")!);
    await sharedPage.close();
    const scan = await new AxeBuilder({ page }).include("#qr-container").include("#btn-qr")
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
    expect(scan.violations).toEqual([]);

    if (algorithm === "rsa4096") {
      await page.locator("#seal-message").fill("Library notice");
      await page.locator("#btn-seal").click();
      await expect(page.locator("#seal-output")).toBeVisible();
      await page.locator("#btn-open").click();
      await expect(page.locator("#open-result")).toContainText("Library notice");
    }
    await toggle.press("Enter");
    await expect(toggle).toHaveAttribute("aria-expanded", "false");
    await expect(image).toBeHidden();
    expect(errors).toEqual([]);
  });
}
