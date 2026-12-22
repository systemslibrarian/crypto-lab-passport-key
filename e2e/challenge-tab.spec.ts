import { expect, test, type Page } from '@playwright/test';

/** The Challenge is the last tab of this lab. These tests are about the tab and its links, not about the game. */

const tab = (page: Page) => page.getByRole('tab', { name: 'Challenge', exact: true });
const heading = (page: Page) => page.locator('#challenge h2').first();

test('the tab puts #challenge in the address, and another tab takes it out', async ({ page }) => {
  await page.goto('.');
  await tab(page).click();
  await expect(page).toHaveURL(/#challenge$/);
  await expect(page.locator('#panel-challenge')).toBeVisible();
  await expect(page.locator('main > .panel:visible')).toHaveCount(1);
  await page.getByRole('tab', { name: /How Many Guesses/ }).click();
  await expect(page).toHaveURL(/\/crypto-lab-passport-key\/$/);
  await expect(page.locator('#panel-challenge')).toBeHidden();
});

test('the arrow keys, Home and End reach the tab', async ({ page }) => {
  await page.goto('.');
  await page.getByRole('tab', { name: /The Printed Data/ }).focus();
  await page.keyboard.press('ArrowLeft');
  await expect(tab(page)).toBeFocused();
  await expect(tab(page)).toHaveAttribute('aria-selected', 'true');
  await expect(page).toHaveURL(/#challenge$/);
  await page.keyboard.press('ArrowRight');
  await expect(page.getByRole('tab', { name: /The Printed Data/ })).toBeFocused();
  await expect(page).not.toHaveURL(/#/);
  await page.keyboard.press('End');
  await expect(tab(page)).toBeFocused();
  await page.keyboard.press('Home');
  await expect(page.locator('#panel-printed')).toBeVisible();
});

test('a program survives a change of tab and of the printed data', async ({ page }) => {
  await page.goto('./#challenge');
  await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return bytes(32)  # my own program\n');
  // The first visit to tab 1 draws it now, because the page opened with the Challenge.
  await page.getByRole('tab', { name: /The Printed Data/ }).click();
  await page.getByRole('button', { name: 'Generate a fictional document' }).click();
  await tab(page).click();
  await expect(page.locator('#student-code')).toHaveValue(/my own program/);
});

test('the quick reference says what recover() returns in this lab', async ({ page }) => {
  await page.goto('./#challenge');
  await expect(page.locator('#student-python-reference')).toContainText('recover(oracle) returns 32 bytes: k_enc + k_mac');
  await expect(page.locator('#student-python-reference')).not.toContainText('serialized bytes');
});

for (const [name, width] of [['desktop', 1280], ['phone', 380]] as const) {
  test(`every link to the Challenge shows its title (${name})`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.goto('./#challenge');
    await expect(heading(page)).toBeInViewport();
    await page.locator('#student-share').click();
    const share = new URL(await page.locator('#student-share-link').inputValue()).hash;
    expect(share).toMatch(/^#share=/);
    for (const link of ['#attack-challenge', '#student-adversary', share]) {
      const other = await page.context().newPage();
      await other.setViewportSize({ width, height: 800 });
      await other.goto(`./${link}`);
      await expect(tab(other)).toHaveAttribute('aria-selected', 'true');
      await expect(heading(other), link.slice(0, 20)).toBeInViewport();
      // The sticky bar at the top of the site must not cover the title.
      await expect.poll(async () => {
        const bar = await other.locator('.cl-topbar').boundingBox();
        const title = await heading(other).boundingBox();
        return title!.y >= bar!.y + bar!.height;
      }, { message: link.slice(0, 20) }).toBe(true);
      await other.close();
    }
  });
}
