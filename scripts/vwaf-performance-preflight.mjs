/** Offline qualification of redacted, normalized native span exports.
 * No provider API calls, configuration changes or release authorization.
 * A matching schema or digest is not independent proof of production origin.
 */
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {resolve} from "node:path";

const PHASES=Object.freeze(["total","core","state","content"]);
const DAY=86400000,MAX_ROWS=50000,MAX_INPUT=16*1024*1024;
const count=n=>Number.isSafeInteger(n)&&n>=0;
const positive=n=>count(n)&&n>0;
const rate=n=>typeof n==="number"&&Number.isFinite(n)&&n>0&&n<=1;
const token=s=>typeof s==="string"&&/^[A-Za-z0-9._:-]{1,128}$/.test(s);
const sha=s=>typeof s==="string"&&/^[a-f0-9]{40}$/.test(s);
const digest=s=>typeof s==="string"&&/^[a-f0-9]{64}$/.test(s);
const check=(ok,msg)=>{if(!ok)throw Error(msg)};
const exact=(obj,keys)=>obj&&typeof obj==="object"&&!Array.isArray(obj)&&Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));
const percentile=(sorted,p)=>sorted[Math.ceil(sorted.length*p)-1];
function stats(values){
 const s=values.slice().sort((a,b)=>a-b);
 return {samples:s.length,nonzeroSamples:s.filter(v=>v>0).length,
  p50Ms:s.length?percentile(s,.50):null,p95Ms:s.length?percentile(s,.95):null,
  p99Ms:s.length?percentile(s,.99):null,maxMs:s.length?s[s.length-1]:null};
}
export function summarizePerformance({data,expected}={}){
 check(exact(expected,["candidate","deployment","workerVersion","scope","startMs","endMs","sampleRate","observedInvocations"])&&
  sha(expected.candidate)&&token(expected.deployment)&&token(expected.workerVersion)&&token(expected.scope)&&
  count(expected.startMs)&&positive(expected.endMs)&&expected.endMs>expected.startMs&&expected.endMs-expected.startMs<=DAY&&
  rate(expected.sampleRate)&&positive(expected.observedInvocations)&&expected.observedInvocations<=MAX_ROWS,"Invalid independently supplied measurement context");
 check(exact(data,["schema","source","measurement","sourceExportSha256","candidate","deployment","workerVersion","scope","startMs","endMs","sampleRate","observedInvocations","samples"])&&
  data.schema==="vwaf-normalized-native-spans-v1"&&data.source==="cloudflare-workers-observability"&&
  data.measurement==="native-span-elapsed-ms"&&digest(data.sourceExportSha256),"Unexpected normalized export schema");
 for(const k of Object.keys(expected))check(data[k]===expected[k],"Measurement context mismatch");
 check(Array.isArray(data.samples)&&data.samples.length===expected.observedInvocations,"Missing or excess invocation rows");
 const series=Object.fromEntries(PHASES.map(p=>[p,[]])),seen=new Set();
 for(const row of data.samples){
  // Only locally generated opaque keys; never accept raw request metadata.
  check(exact(row,["sampleKey","atMs","durationsMs"])&&typeof row.sampleKey==="string"&&/^[a-f0-9]{32}$/.test(row.sampleKey)&&
   !seen.has(row.sampleKey)&&count(row.atMs)&&row.atMs>=data.startMs&&row.atMs<data.endMs,"Invalid, duplicate or out-of-window invocation");
  seen.add(row.sampleKey);
  const d=row.durationsMs;
  check(d&&typeof d==="object"&&!Array.isArray(d)&&Object.hasOwn(d,"total")&&Object.hasOwn(d,"core")&&
   (!Object.hasOwn(d,"content")||Object.hasOwn(d,"state"))&&Object.keys(d).every(k=>PHASES.includes(k)),"Invalid phase coverage");
  for(const [phase,v] of Object.entries(d)){
   check(typeof v==="number"&&Number.isFinite(v)&&v>=0&&v<=DAY,"Invalid elapsed duration");
   // Allow 1 ms of clock quantization between overlapping parent/child timings.
   if(phase!=="total")check(v<=d.total+1,"Phase duration exceeds total");
   series[phase].push(v);
  }
 }
 const phases=Object.fromEntries(PHASES.map(p=>[p,stats(series[p])]));
 // Proposed preflight sufficiency rules, NOT a replacement for GA policy.
 const minimum={total:1000,core:1000,state:100,content:100};
 const insufficient=PHASES.filter(p=>phases[p].samples<minimum[p]||phases[p].nonzeroSamples===0);
 return {schema:"vwaf-performance-preflight-v1",candidate:expected.candidate,deployment:expected.deployment,workerVersion:expected.workerVersion,
  scope:expected.scope,startMs:expected.startMs,endMs:expected.endMs,sampleRate:expected.sampleRate,
  sourceExportSha256:data.sourceExportSha256,measurement:"native-span-elapsed-ms",phases,minimum,insufficient,
  totalBelow5Ms:phases.total.p95Ms<5,coreBelow5Ms:phases.core.p95Ms<5,
  preflightTargetMet:insufficient.length===0&&phases.total.p95Ms<5,
  productionQualified:false,releaseAuthorized:false,
  limitation:"Offline normalization and percentile checks only. Export completeness, authenticity, sampling representativeness, deployment mapping and independent review require external verification. Elapsed spans are not CPU time."};
}
/** Conservative planning only. A sampling probability is not a hard cap.
 * Unknown billing or unverified upper bounds must never yield activation.
 */
export function planTraceBudget(input={},now=Date.now()){
 const blocked=reason=>({schema:"vwaf-trace-budget-plan-v1",state:"blocked",reason,recommendedRate:0,activationAuthorized:false});
 if(!input||input.billingVerified!==true||input.zeroCostConfirmed!==true||input.upperBoundsVerified!==true)
  return blocked("Billing, zero-cost allowance or usage upper bounds are unverified");
 if(!count(now)||!count(input.verifiedAt)||input.verifiedAt>now||now-input.verifiedAt>3600000||
  !count(input.windowStart)||!positive(input.windowEnd)||input.windowStart>now||now>=input.windowEnd||
  input.windowEnd-input.windowStart>DAY||!positive(input.pricingValidUntil)||input.pricingValidUntil<input.windowEnd||
  !token(input.accountingUnit)||!positive(input.included)||!count(input.used)||!count(input.reservedOtherUsage)||
  !positive(input.maxRemainingInvocations)||!positive(input.maxEventsPerInvocation)||!rate(input.requestedRate))
  return blocked("Incomplete, stale or invalid quota context");
 const upper=input.maxRemainingInvocations*input.maxEventsPerInvocation;
 const committed=input.used+input.reservedOtherUsage;
 if(!Number.isSafeInteger(upper)||!Number.isSafeInteger(committed))return blocked("Unsafe quota arithmetic");
 const remaining=Math.max(0,input.included-committed);
 const covered=upper<=remaining;
 return {schema:"vwaf-trace-budget-plan-v1",state:covered?"bounded-plan":"blocked",
  reason:covered?"Verified worst-case event estimate fits stated allowance; separate approval required":"Probabilistic sampling cannot guarantee the worst-case budget",
  accountingUnit:input.accountingUnit,remaining,worstCaseAdditionalEvents:upper,
  estimatedRateOnly:Math.min(input.requestedRate,remaining/upper),
  recommendedRate:covered?input.requestedRate:0,activationAuthorized:false,
  limitation:"No account-wide runtime cap is implemented. Upper bounds must include all provider-generated spans and other usage; provider billing verification and operator approval remain mandatory."};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 try{
  const chunks=[];let size=0;
  for await(const chunk of process.stdin){const b=Buffer.from(chunk);size+=b.length;check(size<=MAX_INPUT,"Input exceeds 16 MiB");chunks.push(b)}
  check(size>0,"Missing input");
  const bytes=Buffer.concat(chunks),input=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
  check(input?.operation==="summarize"||input?.operation==="budget","Unknown operation");
  const report=input.operation==="summarize"?summarizePerformance(input):planTraceBudget(input.budget);
  console.log(JSON.stringify({...report,inputSha256:createHash("sha256").update(bytes).digest("hex")}));
  if(input.operation==="summarize"?!report.preflightTargetMet:report.state!=="bounded-plan")process.exitCode=2;
 }catch{console.error("VWAF performance preflight rejected input");process.exitCode=2}
}
