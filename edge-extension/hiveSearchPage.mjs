export async function hiveSearchPage({url,query,kind,httpTimeout,compact=false}) {
        const root=document.querySelector('[ng-app]')||document.documentElement;
        const injector=window.angular?.element(root).injector()||window.angular?.element(document.body).injector();
        if(!injector)return {status:0,error:'ANGULAR_INJECTOR_UNAVAILABLE'};
        try{
          const r=await injector.get('$http').post(url,query,{timeout:httpTimeout});
          const rows=Array.isArray(r.data)?r.data:[];
          const safe=kind==='tasks'?rows.map(t=>({id:String(t._id||t.id||''),routeId:String(t._parent||''),title:String(t.title||''),status:String(t.status||''),group:String(t.group||'')})):kind==='observables'?rows.map(o=>({id:String(o._id||o.id||''),dataType:String(o.dataType||''),data:String(o.data||''),tlp:o.tlp??null,ioc:Boolean(o.ioc)})):rows.map(c=>({routeId:String(c._id||''),caseId:String(c.caseId??''),title:String(c.title||''),status:String(c.status||''),severity:Number(c.severity),owner:String(c.owner||''),customer:String(c.customFields?.kH?.string||c.tags?.find?.(x=>/^kh=/i.test(String(x)))?.replace(/^kh=/i,'')||'').trim().toLowerCase(),tags:Array.isArray(c.tags)?c.tags.map(String):[],resolutionStatus:String(c.resolutionStatus||''),summary:compact?'':String(c.summary||''),description:compact?'':String(c.description||''),createdAt:c._createdAt||c.createdAt||null,updatedAt:c._updatedAt||c.updatedAt||null}));
          return {status:r.status,total:r.headers('x-total'),rows:safe};
        }catch(e){return {status:Number(e.status)||0,error:Number(e.status)?`HTTP_${e.status}`:'READ_REQUEST_FAILED'};}
      }
