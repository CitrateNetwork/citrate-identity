import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect, type Page, type Route, test } from '@playwright/test';
import { renderCaptureUI } from '../../src/verify-ui.js';

const DEK_BASE64 = Buffer.alloc(32, 7).toString('base64');

let server: Server;
let baseUrl: string;

test.beforeAll(async () => {
  server = createServer((req, res) => {
    if (req.method === 'GET' && req.url?.startsWith('/verify?')) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(renderCaptureUI());
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${port}`;
});

test.afterAll(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
});

async function fulfillDek(route: Route): Promise<void> {
  await route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify({ dek: DEK_BASE64 }),
  });
}

async function delayKeyImport(page: Page): Promise<void> {
  await page.addInitScript({
    content: `
      const originalImportKey = crypto.subtle.importKey.bind(crypto.subtle);
      const originalEncrypt = crypto.subtle.encrypt.bind(crypto.subtle);
      let releaseDekImport;
      const dekImportGate = new Promise((resolve) => { releaseDekImport = resolve; });
      globalThis.releaseDekImport = releaseDekImport;
      globalThis.encryptCalls = 0;
      Object.defineProperty(crypto.subtle, 'importKey', {
        configurable: true,
        value: async (...args) => {
          await dekImportGate;
          return originalImportKey(...args);
        },
      });
      Object.defineProperty(crypto.subtle, 'encrypt', {
        configurable: true,
        value: (...args) => {
          globalThis.encryptCalls += 1;
          return originalEncrypt(...args);
        },
      });
    `,
  });
}

test('keeps desktop encryption submissions disabled until DEK import succeeds', async ({ page }) => {
  let dekRequests = 0;
  let consentRequests = 0;
  await delayKeyImport(page);
  await page.route('**/verify/dek?**', async (route) => {
    dekRequests += 1;
    await fulfillDek(route);
  });
  await page.route('**/verify/consent', async (route) => {
    consentRequests += 1;
    await route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
  });

  await page.goto(`${baseUrl}/verify?session=desktop-session`);

  await expect(page.locator('#btn-consent')).toBeDisabled();
  await expect(page.locator('#btn-document')).toBeDisabled();
  await expect(page.locator('#btn-id-use')).toBeDisabled();
  await expect(page.locator('#btn-live-use')).toBeDisabled();
  await page.locator('#name').fill('Ada Lovelace');
  await page.locator('#dob').fill('1815-12-10');
  await page.locator('#idtype').selectOption('passport');
  await page.locator('#street').fill('1 Secure Way');
  await page.locator('#city').fill('London');
  await page.locator('#country').selectOption('GB');
  await page.locator('#nationality').selectOption('GB');
  await page.locator('#c-bipa').check();
  await page.locator('#c-terms').check();
  await page.evaluate("document.getElementById('btn-consent').onclick()");

  expect(await page.evaluate('globalThis.encryptCalls')).toBe(0);
  expect(consentRequests).toBe(0);
  await expect(page.locator('#alert')).toHaveText('Secure encryption is not ready. Retry secure setup.');

  await page.evaluate('globalThis.releaseDekImport()');
  await expect(page.locator('#btn-consent')).toBeEnabled();
  await page.locator('#btn-dek-retry').dispatchEvent('click');
  await expect.poll(() => dekRequests).toBe(2);
  await expect(page.locator('#btn-consent')).toBeEnabled();
});

test('shows a recoverable DEK fetch failure and retries without losing entered state', async ({ page }) => {
  let requests = 0;
  let releaseRetry: (() => void) | undefined;
  const retryGate = new Promise<void>((resolve) => { releaseRetry = resolve; });
  await page.route('**/verify/dek?**', async (route) => {
    requests += 1;
    if (requests === 1) {
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'temporarily_unavailable' }),
      });
      return;
    }
    if (requests === 2) await retryGate;
    await fulfillDek(route);
  });

  await page.goto(`${baseUrl}/verify?session=retry-session`);
  await expect(page.locator('#btn-consent')).toBeDisabled();
  await expect(page.locator('#alert')).toContainText('Secure setup failed');
  await expect(page.locator('#btn-dek-retry')).toBeVisible();

  await page.locator('#name').fill('Ada Lovelace');
  await page.locator('#c-bipa').check();
  await page.locator('#btn-dek-retry').click();
  await page.locator('#btn-dek-retry').dispatchEvent('click');
  await page.locator('#btn-dek-retry').dispatchEvent('click');

  await expect.poll(() => requests).toBe(2);
  if (!releaseRetry) throw new Error('retry response gate was not initialized');
  releaseRetry();
  await expect(page.locator('#btn-consent')).toBeEnabled();
  await expect(page.locator('#btn-dek-retry')).toBeHidden();
  await expect(page.locator('#name')).toHaveValue('Ada Lovelace');
  await expect(page.locator('#c-bipa')).toBeChecked();
  expect(requests).toBe(2);

  await page.locator('#btn-dek-retry').dispatchEvent('click');
  await expect.poll(() => requests).toBe(3);
  await expect(page.locator('#btn-consent')).toBeEnabled();
});

test('retries a failed DEK import in a fresh cookie-less phone handoff context', async ({ browser, page }) => {
  await page.route('**/verify/dek?**', async (route) => {
    await route.fulfill({
      status: 503,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'temporarily_unavailable' }),
    });
  });
  await page.route('**/verify/handoff', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        mobileUrl: `${baseUrl}/verify?session=phone-session`,
        qrSvg: '<svg viewBox="0 0 1 1"></svg>',
      }),
    });
  });

  await page.goto(`${baseUrl}/verify?session=desktop-handoff-session`);
  await expect(page.locator('#btn-consent')).toBeDisabled();
  await expect(page.locator('#btn-handoff')).toBeEnabled();
  await page.locator('#btn-handoff').click();
  await expect(page.locator('#handoff-url')).toHaveAttribute(
    'href',
    `${baseUrl}/verify?session=phone-session`,
  );
  const mobileUrl = await page.locator('#handoff-url').getAttribute('href');
  expect(mobileUrl).toBe(`${baseUrl}/verify?session=phone-session`);
  if (!mobileUrl) throw new Error('phone handoff did not provide a mobile URL');

  const phoneContext = await browser.newContext();
  try {
    expect(await phoneContext.cookies()).toEqual([]);
    const phonePage = await phoneContext.newPage();
    await phonePage.addInitScript({
      content: `
        const originalImportKey = crypto.subtle.importKey.bind(crypto.subtle);
        let importAttempts = 0;
        Object.defineProperty(crypto.subtle, 'importKey', {
          configurable: true,
          value: async (...args) => {
            importAttempts += 1;
            if (importAttempts === 1) throw new DOMException('forced import failure', 'DataError');
            return originalImportKey(...args);
          },
        });
      `,
    });
    await phonePage.route('**/verify/dek?**', async (route) => {
      expect(route.request().headers().cookie).toBeUndefined();
      await fulfillDek(route);
    });

    await phonePage.goto(mobileUrl);
    await expect(phonePage.locator('#btn-consent')).toBeDisabled();
    await expect(phonePage.locator('#btn-dek-retry')).toBeVisible();
    await phonePage.locator('#name').fill('Grace Hopper');
    await phonePage.locator('#btn-dek-retry').click();

    await expect(phonePage.locator('#btn-consent')).toBeEnabled();
    await expect(phonePage.locator('#name')).toHaveValue('Grace Hopper');
  } finally {
    await phoneContext.close();
  }
});
