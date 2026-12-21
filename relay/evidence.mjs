const namePattern = /^[a-z0-9][a-z0-9._/-]{0,95}$/i;
export function modelName(value) {
  if (typeof value !== 'string' || !namePattern.test(value)) return '';
  return value.toLowerCase().replace(/^(codex-relay|codex|openai)\//,'');
}

export function effortName(value) {
  return ['none','minimal','low','medium','high','xhigh','max','ultra','persistent'].includes(value) ? value : null;
}

function modelBase(value) {
  return value.replace(/-20\d\d-\d\d-\d\d$/,'');
}

function flag(value) {
  if (value === true || /^(1|true|yes)$/i.test(String(value))) return true;
  if (value === false || /^(0|false|no)$/i.test(String(value))) return false;
  return null;
}

export function readSignals(signal, headers, payload) {
  const add = (field,value) => {
    const name = modelName(value);
    if (!name) return;
    if (signal[field] && modelBase(name)!==modelBase(signal[field])) signal.conflict = true;
    signal[field]=name;
  };
  if (headers && typeof headers==='object') {
    for (const [raw,value] of Object.entries(headers)) {
      const key = raw.toLowerCase();
      if (key==='openai-model' || key==='x-openai-model') add('headerModel',value);
      if (key==='x-codex-safety-buffering-enabled') signal.buffering=flag(value) ?? signal.buffering;
      if (key==='x-codex-safety-buffering-faster-model') signal.alternate=modelName(value) || null;
    }
  }
  if (!payload) return;
  add('bodyModel',payload.model);
  const metadata = payload.safety_buffering;
  if (metadata !== undefined && metadata !== null) {
    const enabled = flag(typeof metadata==='object' ? metadata.enabled : metadata);
    if (enabled!==null) signal.buffering=enabled;
    const alternate=modelName(metadata.faster_model || metadata.fasterModel);
    if (alternate) signal.alternate=alternate;
  }
  const effort=effortName(payload.reasoning?.effort ?? payload.reasoning_effort);
  if (effort) signal.reportedEffort=effort;
  for (const [field,value] of Object.entries({
    input:payload.usage?.input_tokens ?? payload.usage?.prompt_tokens,
    output:payload.usage?.output_tokens ?? payload.usage?.completion_tokens,
    reasoning:payload.usage?.output_tokens_details?.reasoning_tokens ?? payload.usage?.completion_tokens_details?.reasoning_tokens
  })) {
    if (Number.isSafeInteger(value) && value>=0) signal[field]=value;
  }
}

export function assess(model,effort,signal={}) {
  const asked=modelName(model);
  const header=modelName(signal.headerModel);
  const body=modelName(signal.bodyModel);
  const reported=header || body;
  const ambiguous=signal.conflict || (header && body && modelBase(header)!==modelBase(body));
  let identity='unknown';
  if (ambiguous) identity='conflict';
  else if (reported && asked) {
    if (asked===reported) identity='match';
    else if (modelBase(reported)===modelBase(asked)) identity='version';
    else identity='mismatch';
  }
  const requestedEffort=effortName(effort);
  const reportedEffort=effortName(signal.reportedEffort);
  return {asked,header,body,identity,requestedEffort,reportedEffort,
    effortMismatch:Boolean(requestedEffort && reportedEffort && requestedEffort!==reportedEffort),
    buffering:typeof signal.buffering==='boolean' ? signal.buffering : null,
    alternate:modelName(signal.alternate) || null,
    input:signal.input ?? null,output:signal.output ?? null,reasoning:signal.reasoning ?? null};
}

export function newQuality() {
  return {observed:0, missing:0, mismatches:0, conflicts:0, effortMismatches:0,
    last:null, mismatchTimes:[], until:0};
}

export function recordEvidence(record, evidence, now) {
  record.last={...evidence,time:now};
  if (evidence.identity==='unknown') record.missing++;
  else record.observed++;
  if (evidence.effortMismatch) record.effortMismatches++;
  if (evidence.identity==='conflict') record.conflicts++;
  if (evidence.identity==='mismatch') {
    record.mismatches++;
    const pair=evidence.asked+'|'+(evidence.header || evidence.body);
    record.pair=pair;
    record.mismatchTimes=record.mismatchTimes.filter(time=>time>now-30*60000);
    record.mismatchTimes.push(now);
    if (record.mismatchTimes.length>=3) {
      record.until=now+60*60000;
      record.mismatchTimes=[];
    }
  } else {
    record.mismatchTimes=[];
  }
}

export function evidenceState(record, now) {
  if (!record?.last) return 'unobserved';
  if (record.until>now) return 'quarantined';
  if (record.until && record.last.time<record.until) return 'recheck';
  if (now-record.last.time>24*3600000) return 'stale';
  if (record.last.identity==='mismatch' || record.last.identity==='conflict' || record.last.effortMismatch) return 'review';
  if (record.last.identity==='unknown') return 'unknown';
  return 'consistent';
}
