import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {importCloudflareSpans} from "../scripts/vwaf-cloudflare-span-import.mjs";

const account="1".repeat(32), start=Date.UTC(2026,10,29,6), end=start+3600000;
const expectedBase={candidate:"a".repeat(40),deployment:"test-deployment",workerVersion:"test-version",scope:"test-scope",startMs:start,endMs:end,sampleRate:.01};
function fixture(n=1000){
 const expected={...expectedBase,observedInvocations:n},events=[];
 for(let i=0;i<n;i++){
  const requestId="private-test-request-"+i;
  const traceId=(i+1).toString(16).padStart(32,"0");
  const at=BigInt(start+i*10)*1000000n;
  const spans=[["total",0,i<Math.ceil(n*.95)?4:6],["core",0,1],...(i<Math.min(100,n)?[["state",1,2],["content",2,3]]:[])];
  for(const [phase,lo,hi] of spans){
   const id=events.length+1,spanId=id.toString(16).padStart(16,"0");
   const name="vwaf.inspection."+phase;
   events.push({dataset:"otel",timestamp:start+i*10,$metadata:{id:"event-"+id,requestId,traceId,spanId,spanName:name,startTimeNs:String(at+BigInt(lo)*1000000n),endTimeNs:String(at+BigInt(hi)*1000000n),url:"https://example.invalid/private-data"},$workers:{scriptName:"vynalth-cloudflare-edge",scriptVersion:{id:expected.workerVersion},preview:false,executionModel:"stateless",eventType:"fetch",requestId},source:{name,traceId,spanId,durationMS:hi-lo,private:"do-not-export"}});
  }
 }
 const expectedSpanCount=events.length;
 function page(rows){return {success:true,result:{run:{status:"COMPLETED",accountId:account,timeframe:{from:start,to:end}},statistics:{abr_level:1},events:{count:expectedSpanCount,events:rows}}};}
 const pages=[page(events.slice(0,Math.ceil(events.length/2))),page(events.slice(Math.ceil(events.length/2)))];
 const input=()=>({exportText:JSON.stringify(pages),expected,expectedAccountId:account,expectedSpanCount});
 return {pages,events,expected,input};
}
test("imports all pages and emits only normalized timing data with correct exact percentiles",()=>{
 const f=fixture(),input=f.input(),r=importCloudflareSpans(input);
 assert.equal(r.summary.importedSpans,2200);
 assert.equal(r.summary.phases.total.samples,1000);
 assert.equal(r.summary.phases.total.p95Ms,4);
 assert.equal(r.summary.phases.total.p99Ms,6);
 assert.equal(r.summary.phases.content.samples,100);
 assert.equal(r.summary.preflightTargetMet,true);
 assert.equal(r.summary.sourceExportSha256,createHash("sha256").update(input.exportText).digest("hex"));
 for(const k of ["providerShapeVerified","productionQualified","releaseAuthorized"])assert.equal(r.summary[k],false);
 const output=JSON.stringify(r);
 for(const privateValue of ["private-test-request","private-data","do-not-export"])assert.ok(!output.includes(privateValue));
 assert.equal(new Set(r.data.samples.map(x=>x.sampleKey)).size,1000);
});
test(" rejects mismatched account, version, preview and truncated events",()=>{
 for(const mutate of [
  f=>f.pages[0].result.run.accountId="2".repeat(32),
  f=>f.events[0].$workers.scriptVersion.id="different",
  f=>f.events[0].$workers.preview=true,
  f=>f.events[0].$workers.truncated=true,
  f=>delete f.events[0].$workers
 ]){const f=fixture(4);mutate(f);assert.throws(()=>importCloudflareSpans(f.input()));}
});
test(" rejects duplicates, missing pages and adaptive sampling",()=>{
 for(const mutate of [
  f=>f.pages[0].result.events.events.push(f.events[0]),
  f=>f.pages.pop(),
  f=>f.pages[0].result.statistics.abr_level=2
 ]){const f=fixture(4);mutate(f);assert.throws(()=>importCloudflareSpans(f.input()));}
});
test(" rejects ambiguous invocation correlation and inconsistent native durations",()=>{
 for(const mutate of [
  f=>f.events[0].$workers.requestId="different",
  f=>f.events[1].$metadata.traceId="f".repeat(32),
  f=>f.events[0].source.durationMS=100,
  f=>f.events[0].$metadata.endTimeNs="0",
  f=>f.events[1].$metadata.spanName="vwaf.inspection.unknown"
 ]){const f=fixture(4);mutate(f);assert.throws(()=>importCloudflareSpans(f.input()));}
});
test("small exports remain insufficient and cannot authorize release",()=>{
 const r=importCloudflareSpans(fixture(4).input());
 assert.equal(r.summary.preflightTargetMet,false);assert.equal(r.summary.productionQualified,false);
});
test("CLI emits only aggregate evidence and exits nonzero on insufficient input",()=>{
 const script=fileURLToPath(new URL("../scripts/vwaf-cloudflare-span-import.mjs",import.meta.url));
 const r=spawnSync(process.execPath,[script],{input:JSON.stringify(fixture(4).input()),encoding:"utf8",timeout:10000});
 assert.equal(r.status,2);const report=JSON.parse(r.stdout);
 assert.equal(report.importedSpans,16);assert.equal(report.productionQualified,false);
 assert.ok(!r.stdout.includes("private-test-request"));assert.equal(r.stderr,"");
 const invalid=spawnSync(process.execPath,[script],{input:"{}",encoding:"utf8",timeout:10000});
 assert.equal(invalid.status,2);assert.equal(invalid.stdout,"");assert.match(invalid.stderr,/rejected input/);
});
