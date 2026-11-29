/** Offline importer for Cloudflare Workers Observability telemetry query event envelopes.
 * Documented $metadata / $workers fields only. No network, raw-data output or
 * assumption that one trace is one request. Unverified native shapes fail closed.
 */
import {createHash,randomBytes,createHmac} from "node:crypto";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {summarizePerformance} from "./vwaf-performance-preflight.mjs";
const MAX_BYTES=16*1024*1024,MAX_SPANS=200000,DAY=86400000;
const PHASES=new Set(["total","core","state","content"]);
const PREFIX="vwaf.inspection.";
const check=(ok,msg)=>{if(!ok)throw Error(msg)};
const record=v=>v!==null&&typeof v==="object"&&!Array.isArray(v);
const count=v=>Number.isSafeInteger(v)&&v>=0;
const token=v=>typeof v==="string"&&/^[A-Za-z0-9._:-]{1,128}$/.test(v);
const hex=(v,n)=>typeof v==="string"&&v.length===n&&/^[0-9a-f]+$/.test(v)&&!/^[0]+$/.test(v);
const ns=v=>typeof v==="string"&&/^[0-9]{1,20}$/.test(v);
const hash=b=>createHash("sha256").update(b).digest("hex");
const worker="vynalth-cloudflare-edge";
export function importCloudflareSpans({exportText,expected,expectedAccountId,expectedSpanCount}={}){
 check(typeof exportText==="string"&&exportText.length>0&&Buffer.byteLength(exportText,"utf8")<=MAX_BYTES,"Invalid export size");
 check(record(expected)&&hex(expectedAccountId,32)&&count(expected.startMs)&&count(expected.endMs)&&
  expected.endMs>expected.startMs&&expected.endMs-expected.startMs<=DAY&&token(expected.workerVersion)&&
  Number.isSafeInteger(expected.observedInvocations)&&expected.observedInvocations>0&&expected.observedInvocations<=50000&&
  Number.isSafeInteger(expectedSpanCount)&&expectedSpanCount>=2*expected.observedInvocations&&
  expectedSpanCount<=4*expected.observedInvocations&&expectedSpanCount<=MAX_SPANS,"Invalid export context");
 const bytes=Buffer.from(exportText,"utf8"),sourceExportSha256=hash(bytes);
 const pages=JSON.parse(exportText);
 check(Array.isArray(pages)&&pages.length>0&&pages.length<=1000,"Expected array of telemetry API response envelopes");
 const groups=new Map(),eventIds=new Set(),spanIds=new Set();
 const lo=BigInt(expected.startMs)*1000000n,hi=BigInt(expected.endMs)*1000000n;
 for(const page of pages){
  const r=page?.result,run=r?.run,ev=r?.events;
  check(page?.success===true&&run?.status==="COMPLETED"&&run.accountId===expectedAccountId&&
   run.timeframe?.from===expected.startMs&&run.timeframe?.to===expected.endMs&&
   (r.statistics?.abr_level??run.statistics?.abr_level??1)===1&&Array.isArray(ev?.events)&&ev.events.length>0&&
   count(ev.count)&&ev.count>=ev.events.length&&ev.count<=expectedSpanCount,"Incomplete, adaptively sampled or mismatched query page");
  for(const e of ev.events){
   check(eventIds.size<expectedSpanCount,"Unexpected extra spans");
   const m=e?.$metadata,w=e?.$workers,s=e?.source;
   check(["otel","cloudflare-workers"].includes(e?.dataset)&&record(m)&&record(w)&&
    w.scriptName===worker&&w.scriptVersion?.id===expected.workerVersion&&w.preview!==true&&
    w.executionModel!=="durableObject"&&w.truncated!==true&&w.eventType==="fetch","Missing exact Worker version or invocation provenance");
   const requestId=m.requestId??w.requestId;
   check(token(requestId)&&(m.requestId===undefined||w.requestId===undefined||m.requestId===w.requestId)&&
    token(m.id)&&hex(m.traceId,32)&&hex(m.spanId,16)&&token(m.spanName)&&m.spanName.startsWith(PREFIX),"Missing request/span correlation");
   const phase=m.spanName.slice(PREFIX.length);
   check(PHASES.has(phase)&&!eventIds.has(m.id)&&!spanIds.has(m.traceId+":"+m.spanId),"Unknown or duplicate span");
   check(ns(m.startTimeNs)&&ns(m.endTimeNs),"Missing native nanosecond span timestamps");
   const start=BigInt(m.startTimeNs),end=BigInt(m.endTimeNs);
   check(start>=lo&&end<=hi&&end>=start,"Invalid or incomplete span time window");
   const duration=Number(end-start)/1000000;
   check(Number.isFinite(duration)&&duration<=DAY,"Invalid native elapsed duration");
   if(record(s)){
    if(s.name!==undefined)check(s.name===m.spanName,"Span name mismatch");
    if(s.traceId!==undefined)check(s.traceId===m.traceId,"Trace identifier mismatch");
    if(s.spanId!==undefined)check(s.spanId===m.spanId,"Span identifier mismatch");
    if(s.durationMS!==undefined)check(typeof s.durationMS==="number"&&Number.isFinite(s.durationMS)&&Math.abs(s.durationMS-duration)<=1,"Native duration mismatch");
   }
   eventIds.add(m.id);spanIds.add(m.traceId+":"+m.spanId);
   let group=groups.get(requestId);
   if(!group){group={traceId:m.traceId,phases:new Map()};groups.set(requestId,group);}
   check(group.traceId===m.traceId&&!group.phases.has(phase),"Ambiguous invocation or duplicate phase");
   group.phases.set(phase,{start,end,duration});
  }
 }
 check(eventIds.size===expectedSpanCount&&groups.size===expected.observedInvocations,"Export row or invocation count mismatch");
 // Per-import local secret produces opaque keys; raw request IDs never leave this function.
 const secret=randomBytes(32),samples=[];
 for(const [requestId,group] of groups){
  const total=group.phases.get("total");
  check(total&&group.phases.has("core"),"Incomplete invocation");
  const durationsMs={};
  for(const [phase,v] of group.phases){
   check(v.start>=total.start-1000000n&&v.end<=total.end+1000000n,"Phase lies outside total span");
   durationsMs[phase]=v.duration;
  }
  samples.push({sampleKey:createHmac("sha256",secret).update(requestId).digest("hex").slice(0,32),atMs:Number(total.start/1000000n),durationsMs});
 }
 const data={schema:"vwaf-normalized-native-spans-v1",source:"cloudflare-workers-observability",measurement:"native-span-elapsed-ms",sourceExportSha256,...expected,samples};
 const summary=summarizePerformance({data,expected});
 return {data,summary:{...summary,importedSpans:eventIds.size,source:"cloudflare-workers-observability",providerShapeVerified:false,
  productionQualified:false,releaseAuthorized:false,
  importLimitation:"An offline export is not proof of completeness, provider authenticity, sampling representativeness or production identity. Native custom-span version/request metadata must be checked against real deployed events."}};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 try{
  const chunks=[];let size=0;
  for await(const chunk of process.stdin){const b=Buffer.from(chunk);size+=b.length;check(size<=MAX_BYTES,"Input too large");chunks.push(b)}
  const input=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks)));
  const r=importCloudflareSpans(input);
  // Only aggregate evidence on stdout. Never print raw export or sample keys.
  console.log(JSON.stringify(r.summary));
  if(!r.summary.preflightTargetMet)process.exitCode=2;
 }catch{console.error("VWAF Cloudflare span import rejected input");process.exitCode=2}
}
