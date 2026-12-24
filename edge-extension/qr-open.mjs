export async function qrOpenPage({origin,number,searchId,includeClosed=false}) {
    try {
    if(location.origin!==origin)throw Error('ORIGIN_CHANGED');
    const body=new URLSearchParams({
      dispatch:'performSearch',appName:'Sem',pageId:'OffenseList',resetBeforeSet:'true',
      excludeDismissed:'true',columnSorting:'true',orderBy:'o.start_time',
      sorting:'desc',pageNumber:String(number),pageSize:'100',noBTrail:'true'
    });
    body.set('excludeClosed',includeClosed?'false':'true');
    if(searchId)body.set('searchId',searchId);
    const r=await fetch('/console/do/sem/offensesearch',{
      method:'POST',body,mode:'same-origin',redirect:'error',signal:AbortSignal.timeout(30000)
    });
    if(!r.ok)throw Error('QR_WEB_HTTP_'+r.status);
    const html=await r.text();
    const doc=new DOMParser().parseFromString(html,'text/html');
    doc.querySelectorAll('script,style').forEach(e=>e.remove());
    const text=doc.body.textContent.replace(/\s+/g,' ');
    const excludesClosed=text.includes('Exclude Closed Offenses');
    if(!text.includes('Exclude Hidden Offenses'))throw Error('QR_WEB_HIDDEN_FILTER_UNCONFIRMED');
    if(includeClosed&&excludesClosed)throw Error('QR_WEB_CLOSED_EXCLUDED');
    if(!includeClosed&&!excludesClosed)throw Error('QR_WEB_OPEN_FILTER_UNCONFIRMED');
    const bounds=text.match(/Displaying ([\d,]+) to ([\d,]+) of ([\d,]+) items/i);
    const rows=Array.from(doc.querySelectorAll('#defaultTable tr.datarow'),row=>{
      const values=Array.from(row.cells,c=>c.textContent.trim().replace(/\s+/g,' '));
      const labels=Array.from(row.querySelectorAll('[title],[alt],[aria-label]'))
        .flatMap(element=>['title','alt','aria-label'].map(name=>element.getAttribute(name)))
        .filter(value=>value&&/closed|open|hidden|dismissed/i.test(value)&&value.length<100);
      const attributes=Object.fromEntries(Array.from(row.attributes)
        .filter(attr=>/^(?:archived|dismissedcode|status|closed|close.*time.*|starttimeabs|offensestatus)$/i.test(attr.name))
        .map(attr=>[attr.name,attr.value]));
      return {rowId:row.id,values,attributes,labels};
    });
    if(!bounds&&!rows.length&&/No results were returned/i.test(text))return {rows,total:0};
    if(!bounds)throw Error('QR_WEB_RANGE_UNKNOWN');
    const [first,last,total]=bounds.slice(1).map(x=>Number(x.replaceAll(',','')));
    if(total&&(first!==(number-1)*100+1||last-first+1!==rows.length||last>total))
      throw Error('QR_WEB_RANGE_MISMATCH');
    return {rows,total,searchId:html.match(/searchId=([a-f0-9-]{36})/i)?.[1]};
    } catch(error) {
      return {error:error.message};
    }
}
