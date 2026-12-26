import { expect, test } from '@playwright/test';
import crypto from 'node:crypto';

// E2E-13, E2E-14, E2E-15: Logout invalidation, cross-account isolation, DB outage UX
test('vault security: logout invalidates session, accounts are isolated, outage shows error', async ({ page }) => {
  const runId = crypto.randomBytes(4).toString('hex');
  const userA = `e2e_pw_sa_${runId}`;
  const userB = `e2e_pw_sb_${runId}`;
  const pwA = `PwSecPassA_${crypto.randomBytes(6).toString('hex')}!`;
  const pwB = `PwSecPassB_${crypto.randomBytes(6).toString('hex')}!`;
  const keyAName = `PrivateKeyA ${runId}`;
  const keyASecret = `sk-syn_sec_a_${crypto.randomBytes(8).toString('hex')}`;

  await page.goto('/');
  await page.getByRole('button', { name: 'API Key Vault' }).click();

  // Register User A & User B
  for (const [u, p] of [[userA, pwA], [userB, pwB]]) {
    await page.getByRole('button', { name: 'Need an account?' }).click();
    await page.getByLabel('Username').fill(u);
    await page.getByLabel(/Password/).fill(p);
    await page.getByRole('button', { name: 'Create Account' }).click();
    await expect(page.getByText('Account created in database')).toBeVisible();
  }

  // Sign in as User A and create a key
  await page.getByLabel('Username').fill(userA);
  await page.getByLabel(/Password/).fill(pwA);
  await page.getByRole('button', { name: 'Sign In', exact: true }).click();
  await expect(page.getByText(`Signed in as ${userA}`)).toBeVisible();

  await page.getByLabel('Provider').fill('SynthSec');
  await page.getByLabel('Key Name').fill(keyAName);
  await page.getByLabel(/API Key Secret/).fill(keyASecret);
  await page.getByRole('button', { name: 'Encrypt and Save to Database' }).click();
  await expect(page.locator('table').first()).toContainText(keyAName);

  // Capture User A's session token solely to verify server-side revocation after logout
  const tokenBeforeLogout = await page.evaluate(() => window.sessionStorage.getItem('vaultToken') || '');
  expect(tokenBeforeLogout.length).toBeGreaterThan(10);

  // E2E-13: Sign out clears UI state and revokes server-side session
  const logoutDone = page.waitForResponse(
    resp => resp.url().includes('/vault/auth/logout') && resp.status() === 204
  );
  await page.getByRole('button', { name: 'Sign Out Vault' }).click();
  await logoutDone;
  await expect(page.getByRole('heading', { name: 'Sign in to Vault' })).toBeVisible();
  await expect(page.locator('table')).toHaveCount(0);
  await expect(page.locator('.revealed')).toHaveCount(0);

  const afterLogoutStatus = await page.evaluate(async tok => {
    const r = await fetch('http://localhost:8000/vault/keys', {
      headers: { Authorization: `Bearer ${tok}` }
    });
    return r.status;
  }, tokenBeforeLogout);
  expect(afterLogoutStatus).toBe(401);

  // E2E-14: Sign in as User B -> must NEVER see User A's key
  await page.getByLabel('Username').fill(userB);
  await page.getByLabel(/Password/).fill(pwB);
  await page.getByRole('button', { name: 'Sign In', exact: true }).click();
  await expect(page.getByText(`Signed in as ${userB}`)).toBeVisible();
  await expect(page.locator('body')).not.toContainText(keyAName);
  await expect(page.locator('body')).not.toContainText(keyASecret);

  // E2E-15: Simulated database outage (HTTP 503) -> meaningful error, no false success, no storage fallback
  const outageKeyName = `OutageShouldNotSave ${runId}`;
  const outageSecret = `sk-syn_outage_${crypto.randomBytes(6).toString('hex')}`;
  await page.route('**/vault/keys/import', route =>
    route.fulfill({
      status: 503,
      contentType: 'application/json',
      body: JSON.stringify({ detail: 'Vault database is currently unavailable. No changes were saved.' }),
    })
  );
  await page.getByLabel('Provider').fill('OutageTest');
  await page.getByLabel('Key Name').fill(outageKeyName);
  await page.getByLabel(/API Key Secret/).fill(outageSecret);
  await page.getByRole('button', { name: 'Encrypt and Save to Database' }).click();
  await expect(page.locator('.error').first()).toContainText('No changes were saved');
  await expect(page.locator('body')).not.toContainText(outageKeyName);
  const leaked = await page.evaluate(secret => {
    for (const store of [window.localStorage, window.sessionStorage]) {
      for (let i = 0; i < store.length; i++) {
        if ((store.getItem(store.key(i)!) || '').includes(secret)) return true;
      }
    }
    return false;
  }, outageSecret);
  expect(leaked).toBe(false);
  await page.unroute('**/vault/keys/import');

  await page.getByRole('button', { name: 'Sign Out Vault' }).click();
});
