import { spawn } from 'node:child_process';
import http from 'node:http';

import os from 'node:os';
import path from 'node:path';

const CHROME_PATH = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const PORT = 9224;
const BASE_URL = 'https://idguard-ten.vercel.app';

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
  console.log('=== Starting Real Chrome Browser Audit on Live Production URL ===');
  console.log(`Target Production URL: ${BASE_URL}`);

  const profileDir = path.join(os.tmpdir(), 'chrome-cdp-prod-' + Date.now());
  const chromeProc = spawn(CHROME_PATH, [
    '--headless=new',
    '--disable-extensions',
    `--remote-debugging-port=${PORT}`,
    `--user-data-dir=${profileDir}`,
    '--window-size=1440,900',
    'about:blank'
  ]);

  let wsUrl = null;
  for (let i = 0; i < 20; i++) {
    await sleep(500);
    try {
      const version = await fetchJson(`http://127.0.0.1:${PORT}/json/version`);
      if (version?.webSocketDebuggerUrl) {
        wsUrl = version.webSocketDebuggerUrl;
        break;
      }
    } catch {}
  }

  if (!wsUrl) {
    console.error('Failed to connect to Chrome CDP.');
    chromeProc.kill();
    process.exit(1);
  }

  const targets = await fetchJson(`http://127.0.0.1:${PORT}/json/list`);
  const pageTarget = targets.find((t) => t.type === 'page');
  if (pageTarget?.webSocketDebuggerUrl) {
    wsUrl = pageTarget.webSocketDebuggerUrl;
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
      if (!desc.includes('adblock360')) {
        collectedErrors.push({ type: 'uncaught_exception', text, desc });
      }
    }

    if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
      const args = (msg.params.args || []).map((a) => a.value || a.description || '').join(' ');
      if (!args.includes('adblock360')) {
        collectedErrors.push({ type: 'console_error', message: args });
      }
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

  // Initial warm-up navigation
  console.log('Performing warm-up navigation to production root...');
  await send('Page.navigate', { url: BASE_URL });
  await sleep(2500);

  console.log('\n--- Auditing All 17 Routes on Live Production Domain ---');

  const auditResults = [];

  for (const route of ROUTES) {
    const targetUrl = `${BASE_URL}/?tab=${route}`;
    await send('Page.navigate', { url: targetUrl });
    await sleep(1500);

    const docEval = await send('Runtime.evaluate', {
      expression: `({
        title: document.title,
        rootChildren: document.getElementById('root')?.children.length || 0,
        hasMain: !!document.querySelector('main, [role="main"], .min-h-screen'),
        hasNav: !!document.querySelector('nav, header, aside'),
        bodyLength: document.body.innerText.trim().length,
        hasErrorBanner: document.body.innerText.includes('Cannot GET') || document.body.innerText.includes('404: NOT_FOUND'),
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth
      })`,
      returnByValue: true
    });

    const info = docEval?.result?.value || {};
    const hasOverflow = info.scrollWidth > info.clientWidth + 5;
    const isMounted = info.rootChildren > 0;
    const status = isMounted && info.hasMain && !info.hasErrorBanner ? 'PASS' : 'FAIL';

    console.log(
      `[ROUTE: ${route.padEnd(23)}] Status: ${status} | Children: ${info.rootChildren} | TextLen: ${info.bodyLength} | Overflow: ${hasOverflow ? 'YES' : 'NO'}`
    );

    auditResults.push({
      route,
      status,
      rootMounted: isMounted,
      hasMain: info.hasMain,
      hasNav: info.hasNav,
      hasOverflow,
      textLength: info.bodyLength
    });
  }

  console.log('\n--- Testing Direct SPA Deep Link Reload on Live Production ---');
  await send('Page.navigate', { url: `${BASE_URL}/?tab=deepfake-detection` });
  await sleep(1500);
  await send('Page.reload');
  await sleep(2000);

  const reloadEval = await send('Runtime.evaluate', {
    expression: `({
      url: window.location.href,
      hasMain: !!document.querySelector('main, [role="main"], .min-h-screen'),
      rootChildren: document.getElementById('root')?.children.length || 0,
      bodyText: document.body.innerText.substring(0, 100).replace(/\\n/g, ' ')
    })`,
    returnByValue: true
  });
  console.log('Production Deep Link Refresh result:', reloadEval?.result?.value);

  console.log('\n--- Testing Mobile Viewport (390x844) on Live Production ---');
  await send('Emulation.setDeviceMetricsOverride', {
    width: 390,
    height: 844,
    deviceScaleFactor: 3,
    mobile: true
  });
  await send('Page.navigate', { url: `${BASE_URL}/?tab=dashboard` });
  await sleep(1500);

  const mobileEval = await send('Runtime.evaluate', {
    expression: `({
      title: document.title,
      rootChildren: document.getElementById('root')?.children.length || 0,
      hasMain: !!document.querySelector('main, [role="main"], .min-h-screen'),
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth
    })`,
    returnByValue: true
  });
  console.log('Mobile Dashboard result:', mobileEval?.result?.value);

  console.log('\n=== Live Production Audit Summary ===');
  console.log(`Target Production URL: ${BASE_URL}`);
  console.log(`Total Routes Verified: ${auditResults.length}`);
  console.log(`Passed Routes: ${auditResults.filter((r) => r.status === 'PASS').length}/${auditResults.length}`);
  console.log(`404 Asset Errors: ${network404s.length}`);
  console.log(`Unmounted/Blank Routes: ${auditResults.filter((r) => !r.rootMounted).length}`);
  console.log(`App Errors: ${collectedErrors.length}`);

  if (collectedErrors.length > 0) {
    console.log('Errors:', JSON.stringify(collectedErrors.slice(0, 5), null, 2));
  }

  ws.close();
  chromeProc.kill();
  process.exit(auditResults.every((r) => r.status === 'PASS') ? 0 : 1);
}

main().catch((err) => {
  console.error('Audit execution error:', err);
  process.exit(1);
});
