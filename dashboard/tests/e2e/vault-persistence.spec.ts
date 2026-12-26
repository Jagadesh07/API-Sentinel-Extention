import { expect, test } from '@playwright/test';
import crypto from 'node:crypto';

// E2E-01 through E2E-07: Readiness, auth, generate, import, refresh, storage clear, fresh context
test('vault persistence across refresh, storage deletion, and fresh browser context', async ({ browser }) => {
  const runId = crypto.randomBytes(4).toString('hex');
  const username = `e2e_pw_p_${runId}`;
  const password = `PwTestPass_${crypto.randomBytes(6).toString('hex')}!`;
  const importedSecret = `sk-syn_pw_imp_${crypto.randomBytes(8).toString('hex')}`;
  const importedName = `PW Imported ${runId}`;
  const generatedName = `PW Generated ${runId}`;

  const context1 = await browser.newContext();
  const page = await context1.newPage();

  const healthPromise = page.waitForResponse(
    resp => resp.url().includes('/health') && resp.status() === 200
  );

  // E2E-01: Dashboard readiness & live Neon Connected badge
  await page.goto('/');
  const healthResp = await healthPromise;
  const healthJson = await healthResp.json();
  expect(healthJson.database.provider).toBe('postgresql');
  expect(healthJson.database.ready).toBe(true);
  await expect(page.locator('.db-status-pill')).toContainText('Neon Connected');

  // E2E-02: Register & sign in using actual UI
  await page.getByRole('button', { name: 'API Key Vault' }).click();
  await page.getByRole('button', { name: 'Need an account?' }).click();
  await page.getByLabel('Username').fill(username);
  await page.getByLabel(/Password/).fill(password);
  await page.getByRole('button', { name: 'Create Account' }).click();
  await expect(page.getByText('Account created in database')).toBeVisible();

  await page.getByLabel('Username').fill(username);
  await page.getByLabel(/Password/).fill(password);
  await page.getByRole('button', { name: 'Sign In', exact: true }).click();
  await expect(page.getByText(`Signed in as ${username}`)).toBeVisible();

  // E2E-03: Generate synthetic API-Sentinel internal key through UI
  await page.getByRole('button', { name: 'Generate Internal Key' }).click();
  await page.getByLabel('Key Name').fill(generatedName);
  const genRespPromise = page.waitForResponse(
    resp => resp.url().includes('/vault/keys/generate') && resp.request().method() === 'POST'
  );
  await page.getByRole('button', { name: 'Generate & Save Internal Key' }).click();
  const genResp = await genRespPromise;
  expect(genResp.status()).toBe(201);
  await expect(page.locator('.revealed')).toContainText('asv_');
  const keysTable = page.locator('table').first();
  await expect(keysTable).toContainText(generatedName);
  await page.getByRole('button', { name: 'Hide & Clear' }).click();
  await expect(page.locator('.revealed')).toHaveCount(0);

  // E2E-04: Import harmless synthetic third-party key through UI
  await page.getByRole('button', { name: 'Import Key' }).click();
  await page.getByLabel('Provider').fill('SynthPW');
  await page.getByLabel('Key Name').fill(importedName);
  await page.getByLabel(/API Key Secret/).fill(importedSecret);
  const impRespPromise = page.waitForResponse(
    resp => resp.url().includes('/vault/keys/import') && resp.request().method() === 'POST'
  );
  await page.getByRole('button', { name: 'Encrypt and Save to Database' }).click();
  const impResp = await impRespPromise;
  expect(impResp.status()).toBe(201);
  await expect(page.getByText(`Encrypted and committed "${importedName}" to database.`)).toBeVisible();
  await expect(keysTable).toContainText(importedName);
  await expect(keysTable).not.toContainText(importedSecret);

  const storageHasSecret = await page.evaluate(secret => {
    for (const store of [window.localStorage, window.sessionStorage]) {
      for (let i = 0; i < store.length; i++) {
        const k = store.key(i)!;
        if ((store.getItem(k) || '').includes(secret)) return true;
      }
    }
    return false;
  }, importedSecret);
  expect(storageHasSecret).toBe(false);

  // E2E-05: Browser refresh persistence
  const listAfterReload = page.waitForResponse(
    resp => resp.url().endsWith('/vault/keys') && resp.status() === 200
  );
  await page.reload();
  await page.getByRole('button', { name: 'API Key Vault' }).click();
  await listAfterReload;
  await expect(page.locator('table').first()).toContainText(generatedName);
  await expect(page.locator('table').first()).toContainText(importedName);

  // E2E-06: Clear browser storage in isolated context & re-authenticate
  await page.evaluate(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
  });
  await context1.clearCookies();
  await page.reload();
  await page.getByRole('button', { name: 'API Key Vault' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in to Vault' })).toBeVisible();
  await expect(page.locator('table')).toHaveCount(0);

  await page.getByLabel('Username').fill(username);
  await page.getByLabel(/Password/).fill(password);
  await page.getByRole('button', { name: 'Sign In', exact: true }).click();
  await expect(page.locator('table').first()).toContainText(generatedName);
  await expect(page.locator('table').first()).toContainText(importedName);
  await context1.close();

  // E2E-07: Brand-new isolated browser context (zero inherited client state)
  const context2 = await browser.newContext();
  const page2 = await context2.newPage();
  await page2.goto('/');
  await page2.getByRole('button', { name: 'API Key Vault' }).click();
  await expect(page2.getByRole('heading', { name: 'Sign in to Vault' })).toBeVisible();
  await page2.getByLabel('Username').fill(username);
  await page2.getByLabel(/Password/).fill(password);
  await page2.getByRole('button', { name: 'Sign In', exact: true }).click();
  await expect(page2.locator('table').first()).toContainText(generatedName);
  await expect(page2.locator('table').first()).toContainText(importedName);

  // Clean logout
  await page2.getByRole('button', { name: 'Sign Out Vault' }).click();
  await expect(page2.getByRole('heading', { name: 'Sign in to Vault' })).toBeVisible();
  await context2.close();
});
