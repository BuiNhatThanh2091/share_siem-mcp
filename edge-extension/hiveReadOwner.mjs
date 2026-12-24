export async function hiveReadOwner(login) {
        const root=document.querySelector('[ng-app]')||document.documentElement,injector=window.angular?.element(root).injector()||window.angular?.element(document.body).injector();
        if(!injector)return null;
        try{const r=await injector.get('$http').get(`/api/user/${encodeURIComponent(login)}`,{timeout:30000});return {id:String(r.data?._id||r.data?.id||''),name:String(r.data?.name||''),status:String(r.data?.status||'')};}catch(e){return {error:Number(e.status)?`HTTP_${e.status}`:'READ_REQUEST_FAILED',status:Number(e.status)||0};}
}
