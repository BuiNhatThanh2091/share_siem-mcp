export function hostPattern(origin) {
  return 'https://' + new URL(origin).hostname + '/*';
}

export function parseSite(value, platform) {
  const url = new URL(value.trim());
  if (url.protocol !== 'https:' || url.username || url.password) throw Error('Cần URL HTTPS không chứa tên đăng nhập hoặc mật khẩu.');
  if (!['elastic', 'qradar'].includes(platform)) throw Error('Loại SIEM chưa được hỗ trợ.');
  const space = platform === 'elastic' ? url.pathname.match(/^\/s\/[\w-]+(?=\/|$)/)?.[0] : null;
  return {origin:url.origin, platform, target:url.origin + (space || '')};
}

export async function configuredSites() {
  const {siemSites = []} = await chrome.storage.local.get('siemSites');
  return siemSites;
}
export function discoverTabs(tabs) {
  const sites = new Map();
  for (const tab of tabs) {
    if (!tab.url?.startsWith('https://')) continue;
    const url = new URL(tab.url);
    if (url.searchParams.has('siemInventory')) continue;
    const space = url.pathname.match(/^(\/s\/[\w-]+)?\/app\/(?:security|discover|dashboards|home|management|dev_tools)(?:\/|$)/);
    const qr = /^\/console\/qradar\//i.test(url.pathname);
    const hive = url.pathname === '/index.html' && /^#!\/(?:alerts?|cases?)(?:[/?]|$)/i.test(url.hash);
    if (!space && !qr && !hive) continue;
    const platform = space ? 'elastic' : qr ? 'qradar' : 'thehive';
    const target = url.origin + (space?.[1] || '');
    sites.set(platform + target, {origin:url.origin, platform, target});
  }
  return [...sites.values()];
}
