const form = document.querySelector('#pairing');
form.addEventListener('submit', async event => {
  event.preventDefault();
  await chrome.storage.local.set({token: form.elements.token.value});
  form.reset();
  form.querySelector('output').textContent = 'Đã lưu mã ghép nối.';
});

import {configuredSites, hostPattern, parseSite} from './sites.mjs';

const siteForm = document.querySelector('#site');
const sitesList = document.querySelector('#sites');
const status = siteForm.querySelector('output');

async function renderSites() {
  sitesList.replaceChildren();
  for (const site of await configuredSites()) {
    const granted = await chrome.permissions.contains({origins:[hostPattern(site.origin)]});
    const row = document.createElement('li');
    row.textContent = site.platform + ' · ' + site.target + (granted ? '' : ' · Cần cấp lại quyền');
    sitesList.append(row);
  }
}

siteForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = siteForm.querySelector('button');
  button.disabled = true;
  try {
    const site = parseSite(siteForm.elements.url.value, siteForm.elements.platform.value);
    if (!await chrome.permissions.request({origins:[hostPattern(site.origin)]})) {
      status.textContent = 'Edge chưa cấp quyền cho máy chủ này.';
      return;
    }
    const sites = await configuredSites();
    const existing = sites.findIndex(saved=>saved.origin === site.origin);
    if (existing < 0) sites.push(site);
    else sites[existing] = site;
    await chrome.storage.local.set({siemSites:sites});
    siteForm.reset();
    status.textContent = 'Đã lưu máy chủ.';
    await renderSites();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

void renderSites();
