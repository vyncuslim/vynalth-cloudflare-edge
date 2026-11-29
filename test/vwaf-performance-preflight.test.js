import test from "node:test";
import assert from "node:assert/strict";
import {summarizePerformance,planTraceBudget} from "../scripts/vwaf-performance-preflight.mjs";
const now=Date.UTC(2026,10,29,6),start=now-3600000;
function fixture(n=1000){
 const expected={candidate:"a".repeat(40),deployment:"test-deployment",workerVersion:"test-version",scope:"test-scope",startMs:start,endMs:now,sampleRate:.01,observedInvocations:n};
 const samples=Array.from({length:n},(_,i)=>({sampleKey:i.toString(16).padStart(32,"0"),atMs:start+i,durationsMs:{total:i<950?4:6,core:1,...(i<100?{state:1,content:1}:{})}}));
 return {expected,data:{schema:"vwaf-normalized-native-spans-v1",source:"cloudflare-workers-observability",measurement:"native-span-elapsed-ms",sourceExportSha256:"b".repeat(64),...expected,samples}};
}
test("nearest-rank percentiles retain all normalized rows without claiming production qualification",()=>{
 const r=summarizePerformance(fixture());assert.equal(r.phases.total.p95Ms,4);assert.equal(r.phases.total.p99Ms,6);assert.equal(r.phases.core.samples,1000);assert.equal(r.phases.content.samples,100);assert.equal(r.preflightTargetMet,true);assert.equal(r.productionQualified,false);assert.equal(r.releaseAuthorized,false);
});
test("mismatched deployment, incomplete rows and duplicate invocations reject",()=>{
 let f=fixture();f.data.deployment="other";assert.throws(()=>summarizePerformance(f),/context mismatch/);
 f=fixture();f.data.samples.pop();assert.throws(()=>summarizePerformance(f),/Missing or excess/);
 f=fixture();f.data.samples[1].sampleKey=f.data.samples[0].sampleKey;assert.throws(()=>summarizePerformance(f),/duplicate/);
});
test("out-of-window and unredacted rows reject",()=>{
 let f=fixture();f.data.samples[0].atMs=now;assert.throws(()=>summarizePerformance(f),/out-of-window/);
 f=fixture();f.data.samples[0].requestUrl="https://example.invalid/private";assert.throws(()=>summarizePerformance(f),/Invalid/);
});
test("invalid phases and inconsistent timings reject",()=>{
 let f=fixture();delete f.data.samples[0].durationsMs.state;assert.throws(()=>summarizePerformance(f),/phase coverage/);
 f=fixture();f.data.samples[0].durationsMs.core=100;assert.throws(()=>summarizePerformance(f),/exceeds total/);
 f=fixture();f.data.samples[0].durationsMs.core=-1;assert.throws(()=>summarizePerformance(f),/Invalid elapsed/);
});
test("insufficient, zero-duration and slow samples do not pass preflight",()=>{
 assert.equal(summarizePerformance(fixture(10)).preflightTargetMet,false);
 let f=fixture();for(const row of f.data.samples)row.durationsMs.core=0;assert.equal(summarizePerformance(f).preflightTargetMet,false);
 f=fixture();for(const row of f.data.samples)row.durationsMs.total=5;assert.equal(summarizePerformance(f).preflightTargetMet,false);
});
function budget(){return {billingVerified:true,zeroCostConfirmed:true,upperBoundsVerified:true,verifiedAt:now-1000,windowStart:start,windowEnd:now+3600000,pricingValidUntil:now+86400000,accountingUnit:"test-events",included:200000,used:100000,reservedOtherUsage:20000,maxRemainingInvocations:1000,maxEventsPerInvocation:20,requestedRate:.01};}
test("unknown billing or stale bounds always block",()=>{
 assert.equal(planTraceBudget({},now).recommendedRate,0);
 for(const patch of [{billingVerified:false},{zeroCostConfirmed:false},{upperBoundsVerified:false},{verifiedAt:now-7200000},{pricingValidUntil:now}]){
  assert.equal(planTraceBudget({...budget(),...patch},now).state,"blocked");
 }
});
test("sampling probability cannot substitute for a worst-case quota bound",()=>{
 const r=planTraceBudget({...budget(),used:179999},now);assert.equal(r.state,"blocked");assert.equal(r.recommendedRate,0);assert.equal(r.activationAuthorized,false);
});
test("bounded planning never authorizes activation",()=>{
 const r=planTraceBudget(budget(),now);assert.equal(r.state,"bounded-plan");assert.equal(r.remaining,80000);assert.equal(r.worstCaseAdditionalEvents,20000);assert.equal(r.recommendedRate,.01);assert.equal(r.activationAuthorized,false);
});
