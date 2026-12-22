import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { DATA_DIR } from './config.mjs';
import { modelName } from './evidence.mjs';
import { grade, tasks, version } from './suite.mjs';

let cached, cachedRoot;
let expires=0;
export const lockTimeout = 120000;
export function invalidateReports() { cached = undefined; }

// Inspect the lock even on cache hits. A CLI evaluation may own it in a different process.
export function evaluationLock(root = DATA_DIR) {
  const file = join(root, 'reports', 'evaluation.lock');
  let data, modified;
  try {
    const raw = readFileSync(file, 'utf8');
    try { data = JSON.parse(raw); } catch { /* truncated lock */ }
    if (!data?.pid || !(data.startedAt || data.started)) modified = statSync(file).mtimeMs;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  const now = Date.now();
  const started = data?.startedAt ?? data?.started;
  const validTime = t => Number.isSafeInteger(t) && t > 0 && t <= now + lockTimeout;
  const startedAt = validTime(started) ? started : (modified ?? statSync(file).mtimeMs);
  const updatedAt = validTime(data?.updatedAt) ? data.updatedAt : startedAt;
  const pid = data?.pid;
  let stale = false;
  if (!Number.isInteger(pid) || pid <= 0 || pid > 0x7fffffff) {
    // Allow a legacy writer time to finish creating an empty or truncated file.
    stale = now - (modified ?? statSync(file).mtimeMs) > 10000;
  } else if (now - updatedAt > lockTimeout) {
    try { process.kill(pid, 0); }
    catch (error) { stale = error.code === 'ESRCH'; }
  }
  return { startedAt, stale, instanceId: data?.instanceId };
}
const list=path=>{
  try {return readdirSync(path).filter(name=>name.endsWith('.json'));}
  catch(error) {if (error.code==='ENOENT') return [];throw error;}
};
const read=path=>{
  try {return JSON.parse(readFileSync(path,'utf8').replace(/^\uFEFF/,''));}
  catch {return null;}
};

// Accept legacy six-character reports and the complete anonymous account ID.
export const checkSlot = value => typeof value === 'string' && /^[0-9a-f]{6}(?:[0-9a-f]{6})?$/.test(value) ? value : null;

export function fingerprint(data,source) {
  if (data?.schema!=='fpd-detection-v1' || !Array.isArray(data.rounds)) return [];
  return data.rounds.flatMap(round=>{
    const analysis=round?.analysis;
    const samples=Array.isArray(round?.samples) ? round.samples : [];
    const used=Number(analysis?.used_outputs) || 0;
    const truncated=samples.filter(item=>item?.state==='truncated').length;
    const failed=samples.filter(item=>item?.state!=='complete' && item?.state!=='truncated').length;
    const complete=samples.filter(item=>item?.state==='complete');
    const exact=complete.filter(item=>item.expectedCount>0 && item.count===item.expectedCount &&
      typeof item.rawText==='string' && /^[\d\s,，]+$/.test(item.rawText) &&
      item.rawText.trim().split(/[\s,，]+/).filter(Boolean).length===item.expectedCount &&
      item.rawText.trim().split(/[\s,，]+/).filter(Boolean).every(num=>Number(num)>=1 && Number(num)<=355)).length;
    const probability=analysis?.probability;
    return [{source,at:Date.parse(data.created_at)||0,model:modelName(data.request?.model),
      bank:/^[a-f0-9]{64}$/i.test(data.bank?.reference_sha256)?data.bank.reference_sha256.slice(0,10):'',
      used, complete:complete.length,exact,truncated,failed,
      top:modelName(analysis?.prediction),insufficient:analysis?.evidence?.insufficient!==false,
      probability:used===3 && Number.isFinite(probability) && probability>=0 && probability<=1 ? probability : null}];
  });
}

export function reports(root = DATA_DIR) {
  const lock = evaluationLock(root);
  const lockAt = lock && !lock.stale ? lock.startedAt : null;
  if (cached && cachedRoot === root && cached.lockAt === lockAt && expires>Date.now()) return cached;
  const dir=join(root,'reports');
  const files=list(dir).filter(name=>/^[0-9]{13}-[a-f0-9]{8}\.json$/.test(name)).sort().reverse().slice(0,120);
  let invalid=0;
  const runs=[];
  for (const name of files) {
    const data=read(join(dir,name));
    if (data?.version!==version || !Array.isArray(data.results) || !['magpie','relay'].includes(data.route)) {
      invalid++;continue;
    }
    const results=tasks.map(task=>{
      const row=data.results.find(item=>item?.id===task.id);
      if (!row) return {id:task.id,pass:null,reason:'not_run'};
      return {id:task.id,pass:typeof row.pass==='boolean'?row.pass:null,
        reason:String(row.reason || '').replace(/[^a-z_]/g,'').slice(0,28),
        slot:checkSlot(row.slot),ms:Number(row.ms)||0,status:Number(row.status)||0,
        model:modelName(row.evidence?.body),effort:row.evidence?.reportedEffort || null,
        verification:row.evidence?.identity || 'unknown'};
    });
    runs.push({run:name.slice(0,-5),route:data.route,effort:data.effort,started:data.started,
      finished:data.finished,stopped:data.stopped || null,results,grade:grade(results)});
  }
  const dubias=[];
  const path=join(root,'dubias-results');
  for (const folder of [path,join(path,'controls')]) {
    for (const name of list(folder).filter(file=>!file.startsWith('_') && file!=='summary.json').slice(0,64)) {
      const kind=folder===path?'archive':'magpie';
      dubias.push(...fingerprint(read(join(folder,name)),kind));
    }
  }
  cachedRoot = root;
  cached={version,runs,invalid,dubias,lockAt,
    tasks:tasks.map(({id,title,weight})=>({id,title,weight}))};
  expires=Date.now()+4500;
  return cached;
}
