export function hspBoard(expected) {
    if (location.origin + location.pathname.replace(/\/$/,'') !== expected) return {error:'HSP_ORIGIN_CHANGED'};
    const text = document.body.innerText;
    const loaded=performance.getEntriesByType('resource').some(entry=>{
      try{
        const url=new URL(entry.name);
        return url.origin===location.origin&&url.pathname.endsWith('/alerts/backlog');
      }catch{return false;}
    });
    if (!/alert\s+operations\s+center/i.test(text)&&!loaded) return {error:'HSP_ALERTS_BOARD_NOT_READY'};
    const rows = [];
    for (const row of document.querySelectorAll('div.absolute.left-0.w-full.px-4')) {
      const cells = Array.from(row.firstElementChild?.children || [], cell=>cell.innerText.trim());
      if (cells.length !== 7 || !cells[3] || !cells[4]) continue;
      const [,timestamp,severity,customer,details,status,breachAt] = cells;
      rows.push({timestamp,severity,customer:customer.toLowerCase(),title:details.split('\n')[0],
        hspCaseId:details.match(/(?:^|\n)Case\s*#(\d+)\b/)?.[1] ?? null,status,breachAt});
    }
    if(!rows.length&&!/no (alerts|results|data|records)|không có (cảnh báo|dữ liệu)/i.test(text))
      return {error:loaded?'HSP_ALERT_ROWS_NOT_RECOGNIZED':'HSP_ALERTS_BOARD_NOT_READY'};
    return {scope:'rendered_rows_only',filters:text.split('ACTIVE FILTERS:')[1]?.split('CLEAR ALL')[0]?.trim().slice(0,500),rows};
}
