import { spawn } from 'node:child_process';
import http from 'node:http';

import os from 'node:os';
import path from 'node:path';

const CHROME_PATH = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const PORT = 9222;
const BASE_URL = process.env.PREVIEW_URL || 'http://localhost:4173';
const BYPASS_TOKEN = process.env.VERCEL_BYPASS_TOKEN || '';

const ROUTES = [
  'dashboard',
  'document-verification',
  'face-verification',
  'deepfake-detection',
  'phishing-detection',
  'identity-theft',
  'payment-fraud',
  'account-security',
  'privacy-protection',
  'ai-risk-assessment',
  'threat-alerts',
  'incident-management',
  'evidence-reports',
  'family-protection',
  'system-status',
  'login',
  'register'
];

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch (e) {
          reject(e);
        }
      });
    }).on('error', reject);
  });
}

async function main() {
  console.log('=== Starting Real Chrome Browser Audit on Live Vercel Preview ===');
  console.log(`Target Preview URL: ${BASE_URL}`);

  const profileDir = path.join(os.tmpdir(), 'chrome-cdp-preview');
  const chromeProc = spawn(CHROME_PATH, [
    '--headless=new',
    '--disable-extensions',
    `--remote-debugging-port=${PORT}`,
    `--user-data-dir=${profileDir}`,
    '--window-size=1440,900',
    'about:blank'
  ]);

  let wsUrl = null;
  for (let i = 0; i < 30; i++) {
    await sleep(300);
    try {
      const targets = await fetchJson(`http://127.0.0.1:${PORT}/json`);
      const pageTarget = targets.find((t) => t.type === 'page');
      if (pageTarget && pageTarget.webSocketDebuggerUrl) {
        wsUrl = pageTarget.webSocketDebuggerUrl;
        break;
      }
    } catch {}
  }

  if (!wsUrl) {
    console.error('Failed to connect to Chrome debugging WebSocket!');
    chromeProc.kill();
    process.exit(1);
  }

  const ws = new WebSocket(wsUrl);

  let msgId = 1;
  const pending = new Map();

  function send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = msgId++;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
  }

  const collectedErrors = [];
  const network404s = [];

  await new Promise((resolve) => {
    ws.onopen = resolve;
  });

  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(msg.error);
      else resolve(msg.result);
      return;
    }

    if (msg.method === 'Runtime.exceptionThrown') {
      const text = msg.params?.exceptionDetails?.text || 'Uncaught Exception';
      const desc = msg.params?.exceptionDetails?.exception?.description || '';
      collectedErrors.push({ type: 'uncaught_exception', text, desc });
    }

    if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
      const args = (msg.params.args || []).map((a) => a.value || a.description || '').join(' ');
      collectedErrors.push({ type: 'console_error', message: args });
    }

    if (msg.method === 'Network.responseReceived') {
      const status = msg.params?.response?.status;
      const url = msg.params?.response?.url;
      if (status === 404 && (url.includes('.js') || url.includes('.css') || url.includes('.svg') || url.includes('.png'))) {
        network404s.push({ status, url });
      }
    }
  };

  await send('Runtime.enable');
  await send('Page.enable');
  await send('Network.enable');

  if (BYPASS_TOKEN) {
    await send('Network.setExtraHTTPHeaders', {
      headers: {
        'x-vercel-protection-bypass': BYPASS_TOKEN
      }
    });
  }

  console.log('\n--- Auditing All 15 Feature Areas & Auth Routes on Live Preview ---');
  const routeAuditResults = [];

  for (const route of ROUTES) {
    const targetUrl = `${BASE_URL}/?tab=${route}`;
    await send('Page.navigate', { url: targetUrl });
    await sleep(1500);

    const evalRes = await send('Runtime.evaluate', {
      expression: `({
        title: document.title,
        hasMain: document.querySelector('main') !== null,
        hasRootContent: (document.getElementById('root')?.childElementCount || 0) > 0,
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
        hasOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth
      })`,
      returnByValue: true
    });

    const info = evalRes?.result?.value || {};
    console.log(`[ROUTE: ${route.padEnd(23)}] Title: "${info.title}" | Root Mounted: ${info.hasRootContent} | Main present: ${info.hasMain} | Overflow: ${info.hasOverflow ? 'YES (FAIL)' : 'NO (PASS)'}`);

    routeAuditResults.push({
      route,
      title: info.title,
      hasMain: info.hasMain,
      hasRootContent: info.hasRootContent,
      hasOverflow: info.hasOverflow
    });
  }

  // Also test direct browser reload on a nested route
  console.log('\n--- Testing Browser Reload on Live Preview ---');
  await send('Page.navigate', { url: `${BASE_URL}/?tab=deepfake-detection` });
  await sleep(1000);
  await send('Page.reload');
  await sleep(1200);
  const reloadEval = await send('Runtime.evaluate', {
    expression: `({
      url: window.location.href,
      hasMain: document.querySelector('main') !== null,
      activeView: document.querySelector('.content-area')?.textContent?.includes('Deepfake') || false
    })`,
    returnByValue: true
  });
  console.log('Live Preview SPA Refresh result:', reloadEval?.result?.value);

  ws.close();
  chromeProc.kill();

  console.log('\n=== Live Vercel Preview Audit Summary ===');
  console.log(`Total Routes Verified: ${ROUTES.length}`);
  console.log(`Uncaught JS Exceptions: ${collectedErrors.filter(e => e.type === 'uncaught_exception').length}`);
  console.log(`Console Errors: ${collectedErrors.filter(e => e.type === 'console_error').length}`);
  console.log(`404 Asset Errors: ${network404s.length}`);
  const unmountedCount = routeAuditResults.filter(r => !r.hasRootContent).length;
  console.log(`Unmounted/Blank Routes: ${unmountedCount}`);
  const overflowCount = routeAuditResults.filter(r => r.hasOverflow).length;
  console.log(`Horizontal Overflows: ${overflowCount}`);

  if (collectedErrors.length > 0) {
    console.log('Error details:', JSON.stringify(collectedErrors, null, 2));
  }
}

main().catch((err) => {
  console.error('Audit failed with error:', err);
  process.exit(1);
});

