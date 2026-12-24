import {qrRpcPage} from '../edge-extension/qrRpcPage.mjs';
export async function qrRpc(tab,method,id,times,limit=10){
 if(!['Sem.getMostRecentOffensesList','EventViewer.getTopEventsTable'].includes(method))throw Error('QR_OPERATION_INVALID');
 const result=await tab.evaluate(qrRpcPage,{method,id,times,limit,origin:new URL(tab.url()).origin});
 if(result.error)throw Error(result.error);
 return result;
}
