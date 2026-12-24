export async function hiveResolveOwner(name) {
    const root=document.querySelector('[ng-app]')||document.documentElement;
    const $http=window.angular.element(root).injector().get('$http');
    const r=await $http.post('/api/user/_search?range=0-20',{query:{_or:[{_field:'name',_value:name},{_field:'login',_value:name},{_field:'_id',_value:name}]}},{timeout:20000});
    return Array.isArray(r.data)?r.data.map(u=>({id:String(u._id||u.id||''),name:String(u.name||''),status:String(u.status||'')})):[];
}
