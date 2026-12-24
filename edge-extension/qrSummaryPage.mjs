export async function qrSummaryPage({origin,id}) {
      if(location.origin!==origin)throw Error('ORIGIN_CHANGED');
      const url=new URL('/console/do/sem/offensesummary',origin);
      url.search=new URLSearchParams({appName:'Sem',pageId:'OffenseSummary',summaryId:String(id)});
      const r=await fetch(url,{mode:'same-origin',redirect:'error',signal:AbortSignal.timeout(25000)});
      const raw=await r.text();
      const times=raw.match(/getTopEventsTable.{0,100}?(\d{13}).{0,55}?(\d{13})/)?.slice(1);
      const doc=new DOMParser().parseFromString(raw,'text/html');
      doc.querySelectorAll('script,style,noscript').forEach(e=>e.remove());
      const summary=doc.body.textContent.replace(/\s+/g,' ').trim().slice(0,1500);
      return r.ok&&new RegExp('Offense\\s+'+id+'\\b','i').test(summary)?{summary,times}:null;
}
