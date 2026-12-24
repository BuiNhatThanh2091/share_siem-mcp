export function hiveAlertPage() {
    const visible = e => !!e && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
    const text = e => String(e?.innerText || e?.textContent || '').trim().replace(/\s+/g, ' ');
    const bodyText = document.body?.innerText || '';
    const allMatch = bodyText.match(/\bAll\s*\(\s*(\d+)\s*\)/i);
    const noRecords = /\bNo records\b/i.test(bodyText);
    const table = [...document.querySelectorAll('table')].find(t => {
      const headers = [...t.querySelectorAll('thead th')].map(text);
      return headers.includes('Reference') && headers.includes('Type') && headers.includes('Source') && headers.includes('Severity');
    });
    if (!table) return { ready: false };
    const headers = [...table.querySelectorAll('thead th')].map(text);
    const idx = name => headers.findIndex(h => h.toLowerCase() === name.toLowerCase());
    const refIdx = idx('Reference'), titleIdx = idx('Title'), typeIdx = idx('Type'), srcIdx = idx('Source'), sevIdx = idx('Severity'), dateIdx = idx('Date');
    const rows = [...table.querySelectorAll('tbody tr')].filter(visible).map(tr => {
      const cells = [...tr.cells].map(text);
      const alertId = refIdx >= 0 ? (cells[refIdx] || '') : '';
      const title = titleIdx >= 0 ? (cells[titleIdx] || '') : '';
      const type = typeIdx >= 0 ? (cells[typeIdx] || '') : '';
      const source = srcIdx >= 0 ? (cells[srcIdx] || '') : '';
      const severity = sevIdx >= 0 ? (cells[sevIdx] || '') : '';
      const timestamp = dateIdx >= 0 ? (cells[dateIdx] || '') : '';
      return { alertId, title, type, source, severity, timestamp };
    }).filter(r => r.alertId);
    const activePage = document.querySelector('.pagination li.pagination-page.active, ul.pagination li.active')?.textContent?.trim() || '1';
    const nextDisabled = !document.querySelector('ul.pagination li.pagination-next:not(.disabled) a, .pagination li.pagination-next:not(.disabled) a');
    const loading = [...document.querySelectorAll('[aria-busy="true"],.loading,.spinner,[class*="loading"]')].some(visible);
    return { ready: true, declaredTotal: allMatch ? Number(allMatch[1]) : (noRecords ? 0 : null), noRecords, rows, activePage, nextDisabled, loading };
}
