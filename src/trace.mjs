import {qrWeb} from './ariel.mjs';
import { executeXsiamRestOperation } from './xsiam-rest.mjs';
import { connect, qradar, elastic } from './adapters.mjs';

export function traceCache(run, now = Date.now, ttl = 120000) {
  const entries = new Map();
  return async ({refresh = false, ...input}) => {
    const key = JSON.stringify(input, Object.keys(input).sort());
    const previous = entries.get(key);
    if (!refresh && previous && (!previous.finished || now() - previous.finished < ttl)) {
      const reuse = previous.finished ? 'cache' : 'in_flight';
      return {reuse,...await previous.promise};
    }
    const entry = {};
    entry.promise = Promise.resolve().then(()=>run(input)).then(result=>{
      entry.finished = now();
      return {observedAt:new Date(entry.finished).toISOString(),result};
    });
    entries.set(key,entry);
    while (entries.size > 32) entries.delete(entries.keys().next().value);
    try {
      return {reuse:'fresh',...await entry.promise};
    } catch (error) {
      if (entries.get(key)===entry) entries.delete(key);
      throw error;
    }
  };
}


export async function trace({platform,id,minutes,limit,spaceUrl,browserSource,qradarOrigin}) {
  if (platform === 'elastic') {
    const client = await connect('elk',spaceUrl,browserSource);
    try {
      const result = await elastic(client.call,{spaceUrl,operation:'trace',id,minutes,limit});
      return {platform,source:spaceUrl||'BMS',...result};
    } finally { await client.close(); }
  }
  const number = Number(id);
  if (!/^[1-9]\d*$/.test(id) || !Number.isSafeInteger(number)) throw Error('INVALID_NUMERIC_ID');
  if(platform==='qradar'&&browserSource==='edge_extension'){
    if(!qradarOrigin)throw Error('EDGE_EXTENSION_TARGET_REQUIRED');
    return {platform,...await qrWeb({operation:'events',id:number,minutes,limit,browserSource,qradarOrigin})};
  }
  if (platform === 'xsiam') {
    const result = await executeXsiamRestOperation({operation:'get_alert_multi_events',issueIds:[number]});
    const alert = result.reply?.alerts?.find(row=>String(row.alert_id)===id);
    if (!alert) throw Error('ISSUE_NOT_FOUND');
    return {platform,source:result.apiBaseUrl,alert,hasMore:result.hasMore};
  }
  if(process.env.SIEM_USE_PROFILE==='1'&&!process.env.QRADAR_SEC)return {platform,...await qrWeb({operation:'events',id:number,limit,minutes})};
  const client = await connect('qr');
  try {
    const result = await qradar(client.call,{operation:'events',id:number,minutes,limit});
    return {platform,source:'AEON Ariel',...result};
  } catch (error) {
    if (error.message !== 'qr_HTTP_403' || !client.recentEvents) throw error;
    return {platform,...await qrWeb({operation:'events',id:number,limit,minutes})};
  } finally {await client.close()}
}
