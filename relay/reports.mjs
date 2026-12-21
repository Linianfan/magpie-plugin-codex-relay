import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { DATA_DIR } from './config.mjs';
import { modelName } from './evidence.mjs';
import { grade, tasks, version } from './suite.mjs';

const root=DATA_DIR;
let cached;
let expires=0;
const list=path=>{
  try {return readdirSync(path).filter(name=>name.endsWith('.json'));}
  catch(error) {if (error.code==='ENOENT') return [];throw error;}
};
const read=path=>{
  try {return JSON.parse(readFileSync(path,'utf8').replace(/^\uFEFF/,''));}
  catch {return null;}
};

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

export function reports() {
  if (cached && expires>Date.now()) return cached;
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
        slot:/^[0-9a-f]{6}$/.test(row.slot)?row.slot:null,ms:Number(row.ms)||0,status:Number(row.status)||0,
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
  const lock=read(join(dir,'evaluation.lock'));
  cached={version,runs,invalid,dubias,lockAt:Number(lock?.started)||null,
    tasks:tasks.map(({id,title,weight})=>({id,title,weight}))};
  expires=Date.now()+4500;
  return cached;
}
