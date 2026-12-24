import { chromium } from 'playwright';
import { mkdirSync, writeFileSync, renameSync } from 'node:fs';
import { resolve } from 'node:path';
import { protect, sites } from './session.mjs';

mkdirSync('data', { recursive: true });
const browser = await chromium.launchPersistentContext(resolve('data/profile'), {
  channel: 'msedge', headless: false, viewport: null
});
let previous = '';
async function save() {
  const cookies = (await browser.cookies(Object.values(sites))).filter(cookie =>
    cookie.domain.endsWith('.your-domain.example.com') || cookie.domain === 'your-domain.example.com');
  const value = JSON.stringify(cookies);
  if (cookies.length && previous !== value) {
    writeFileSync('data/session.tmp', protect(value));
    renameSync('data/session.tmp', 'data/session.bin');
    previous = value;
  }
}
const targets = process.argv.slice(2);
for (const name of targets.length ? targets : ['qr','elk']) {
  if (!Object.hasOwn(sites, name)) throw Error('Choose qr or elk');
  const page = await browser.newPage();
  await page.goto(sites[name], {waitUntil:'commit',timeout:30000}).catch(() => console.error('Navigation timeout', name));
}
while (browser.browser()?.isConnected()) {
  try { await save(); } catch { console.error('Session save unavailable'); }
  await new Promise(done => setTimeout(done, 4000));
}
