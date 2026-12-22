import { writeFileSync, renameSync, unlinkSync, mkdirSync, linkSync, statSync, rmSync, rmdirSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { tasks, grade, version, toolVerdict } from './suite.mjs';
import { assess, effortName } from './evidence.mjs';
import { reports, checkSlot, evaluationLock, invalidateReports, lockTimeout } from './reports.mjs';
import { Monitor, isEventStream } from './protocol.mjs';
import { RELAY_PORT, DATA_DIR } from './config.mjs';

const routes={
  relay:[RELAY_PORT,'codex/gpt-6.3-astra'],
  magpie:[3425,'codex/gpt-6.3-astra']
};
const requestTimeout=105000;
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));

function storeReport(folder, report) {
  const file=join(folder,report.run+'.json');
  const temp=`${file}.${process.pid}.tmp`;
  writeFileSync(temp, JSON.stringify(report,null,2));
  renameSync(temp,file);
}

function takeLock(root, folder, startedAt) {
  mkdirSync(folder, { recursive: true });
  const file = join(folder, 'evaluation.lock');
  const owner = { pid: process.pid, startedAt, updatedAt: startedAt, instanceId: randomUUID() };
  const temp = file + '.' + owner.instanceId + '.tmp';
  const busy = () => Object.assign(new Error('evaluation_running'), {status: 409, code: 'evaluation_running'});
  const current = evaluationLock(root);
  if (current) {
    if (!current.stale) throw busy();
    // Serialize recovery and recheck after claiming it. Another runner may already have replaced the lock.
    const guard = file + '.recover';
    try { mkdirSync(guard); }
    catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (Date.now() - statSync(guard).mtimeMs < lockTimeout) throw busy();
      rmdirSync(guard);
      mkdirSync(guard);
    }
    try {
      if (!evaluationLock(root)?.stale) throw busy();
      unlinkSync(file);
    } finally { rmdirSync(guard); }
  }
  try {
    writeFileSync(temp, JSON.stringify(owner), {flag: 'wx', mode: 0o600});
    // Publish a complete file exclusively, without replacing a concurrent winner.
    linkSync(temp, file);
  } catch (error) {
    if (error.code === 'EEXIST') throw busy();
    throw error;
  } finally { rmSync(temp, {force: true}); }
  invalidateReports();
  const owns = () => evaluationLock(root)?.instanceId === owner.instanceId;
  const timer = setInterval(() => {
    try {
      if (!owns()) return clearInterval(timer);
      owner.updatedAt = Date.now();
      writeFileSync(temp, JSON.stringify(owner), {mode: 0o600});
      if (owns()) renameSync(temp, file);
    } catch (error) { console.error('Evaluation heartbeat failed', error.code); }
  }, 15000);
  timer.unref();
  return {
    owns,
    release() {
      clearInterval(timer);
      invalidateReports();
      if (owns()) unlinkSync(file);
      rmSync(temp, {force: true});
    }
  };
}

export function taskRequest(task,model,effort) {
  return {model,store:false,stream:true,instructions:'Complete this synthetic evaluation. Follow the requested output format precisely. Use only the supplied data. No external actions.',
    input:[{role:'user',content:[{type:'input_text',text:task.prompt}]}],
    reasoning:{effort},...(task.tools ? {tools:task.tools,tool_choice:'auto',parallel_tool_calls:false} : {})};
}

export async function evaluateResponse(response,task,job) {
  const slot=checkSlot(response.headers.get('x-relay-slot'));
  const stream=isEventStream(response.headers.get('content-type'));
  const monitor=new Monitor(response.status,Object.fromEntries(response.headers),stream);
  let text='', finalText='', finalCalls=[], completed=false, bytes=0;
  const emitted=[];
  const observe=monitor.observe.bind(monitor);
  monitor.observe=event=>{
    observe(event);
    if (event.type==='response.output_text.delta') text+=event.delta || '';
    if (event.type==='response.output_item.done' && event.item?.type==='function_call') emitted.push(event.item);
    const payload=event.response || event;
    if (['response.completed','response.done'].includes(event.type) || (!stream && payload.status==='completed')) {
      completed=true;
      const outputs=Array.isArray(payload.output) ? payload.output : [];
      finalCalls=outputs.filter(item=>item.type==='function_call');
      finalText=outputs.flatMap(item=>item.content || []).filter(part=>part.type==='output_text').map(part=>part.text).join('');
    }
  };
  for await (const chunk of response.body || []) {
    bytes+=chunk.length;
    if (bytes>2000000) return {status:response.status,slot,pass:null,reason:'response_limit'};
    monitor.write(Buffer.from(chunk));
  }
  const result=monitor.finish();
  const evidence=assess(job.model,job.reasoning.effort,result.quality);
  const data={status:result.status,slot,evidence,cached:result.cached ?? null};
  if (result.observationError) return {...data,pass:null,reason:'incomplete'};
  if (result.status!==200 || result.failed || !completed || result.incomplete) {
    return {...data,pass:null,reason:result.incomplete?'incomplete':'transport'};
  }
  const calls=finalCalls.length ? finalCalls : emitted;
  const answer=(finalText || text).trim();
  if (!answer && !calls.length) return {...data,pass:null,reason:'empty'};
  const pass=Boolean(task.check(answer,calls));
  return {...data,pass,reason:pass?'graded':task.tools?toolVerdict(answer,calls):'wrong_answer'};
}

async function readRelayStatus() {
  const response=await fetch(`http://127.0.0.1:${RELAY_PORT}/stats`,{redirect:'error',signal:AbortSignal.timeout(4000)});
  if (!response.ok) throw new Error('unavailable');
  return response.json();
}

async function fingerprintHold(route) {
  try {
    const info = await readRelayStatus();
    if (info.autoTest?.running) return 'test_running';
    if (route === 'relay' && (!info.healthy || info.service !== 'magpie-relay')) return 'unavailable';
    return '';
  } catch (error) {
    // Direct Magpie evaluations also work without a local Relay.
    return route === 'magpie' && error.cause?.code === 'ECONNREFUSED' ? '' : 'unavailable';
  }
}

async function waitForCapacity() {
  const usage = item => item.short ?? item.week ?? 100;
  for (let attempt=0;attempt<18;attempt++) {
    const info=await readRelayStatus();
    if (info.autoTest?.running) return 'test_running';
    if (!info.healthy || info.service!=='magpie-relay') return 'unavailable';
    if (info.backoff) return 'backoff';
    if (!info.waiting && info.accounts.some(item=>item.state==='ready' && usage(item)<80)) return '';
    if (!info.accounts.some(item=>item.state==='busy' && usage(item)<80)) return 'no_capacity';
    await sleep(2500);
  }
  return 'busy';
}

export async function runSuite(...args) {
  return startSuite(...args);
}

// Acquire synchronously so a competing HTTP request receives 409 before acceptance.
export function startSuite(route='relay', effort='high', progress=()=>{}, root=DATA_DIR) {
  if (!Object.hasOwn(routes,route) || !['low','medium','high','xhigh','max'].includes(effortName(effort))) throw new Error('invalid evaluation settings');
  const [port,model]=routes[route];
  const started=Date.now();
  const report={run:started+'-'+randomUUID().slice(0,8),version,route,model,effort,started,finished:null,results:[],grade:grade([])};
  const folder = join(root, 'reports');
  const lock = takeLock(root, folder, started);
  return runLocked(report, folder, lock, port, progress);
}

async function runLocked(report, folder, lock, port, progress) {
  const {route, model, effort} = report;
  try {
    storeReport(folder, report);
    let hold = await fingerprintHold(route);
    for (const task of tasks) {
      hold ||= route === 'relay' ? await waitForCapacity().catch(() => 'unavailable') : await fingerprintHold(route);
      if (hold) { report.stopped = hold; break; }
      if (!lock.owns()) { report.stopped='lock_lost'; break; }
      const begin=Date.now();
      const request=taskRequest(task,model,effort);
      let result;
      try {
        const response=await fetch('http://127.0.0.1:'+port+'/v1/responses',{
          method:'POST',redirect:'error',signal:AbortSignal.timeout(requestTimeout),
          headers:{authorization:'Bearer magpie','content-type':'application/json',accept:'text/event-stream',
            'x-magpie-session':'relay-eval-'+report.run+'-'+task.id,'x-relay-evaluation':version},
          body:JSON.stringify(request)
        });
        result=await evaluateResponse(response,task,request);
      } catch (error) {
        result={status:0,slot:null,pass:null,reason:error.name==='TimeoutError'?'timeout':'transport'};
      }
      const row={id:task.id,title:task.title,weight:task.weight,...result,ms:Date.now()-begin};
      report.results.push(row);
      report.grade=grade(report.results);
      storeReport(folder, report);
      progress(row);
      if (result.pass===null && ![200,400,422].includes(result.status)) {report.stopped=result.reason;break;}
    }
    report.finished=Date.now();
    storeReport(folder, report);
    return report;
  } finally {lock.release();}
}

if (import.meta.main) {
  const [route='relay',effort='high']=process.argv.slice(2);
  if (route==='history') {
    for (const report of reports().runs.slice(0,20)) console.log(report.run,report.route,report.effort,report.grade);
  } else {
    const report=await runSuite(route,effort,row=>console.log(row.id,row.slot,row.status,row.pass,row.reason,row.ms));
    console.log(report.run,report.grade,report.stopped || '');
    if (report.grade.score===null) process.exitCode=2;
  }
}
