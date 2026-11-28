import test from "node:test";
import assert from "node:assert/strict";
import {startWafSpan,traceWafSync,traceWafAsync} from "./vwaf-tracing.js";
import {enforceVynalthWaf} from "./vwaf-runtime.js";
const enabled={VYNALTH_WAF_TRACING_ENABLED:"true"};
function fixture(){const events=[];return {events,ctx:{tracing:{startSpan(name){events.push(["start",name]);return {end(){events.push(["end",name])}}}}}}}
test("tracing is off unless explicitly enabled",()=>{const f=fixture();assert.equal(traceWafSync(f.ctx,{},"core",()=>42),42);assert.deepEqual(f.events,[])});
test("span names are fixed and closure is idempotent",()=>{const f=fixture();const end=startWafSpan(f.ctx,enabled,"core");end();end();startWafSpan(f.ctx,enabled,"unknown")();assert.deepEqual(f.events,[["start","vwaf.inspection.core"],["end","vwaf.inspection.core"]])});
test("trace failures preserve work and exceptions",async()=>{const bad={tracing:{startSpan(){throw Error("telemetry")}}};assert.equal(traceWafSync(bad,enabled,"core",()=>7),7);const f=fixture();await assert.rejects(traceWafAsync(f.ctx,enabled,"content",async()=>{throw Error("work")}),/work/);assert.deepEqual(f.events,[["start","vwaf.inspection.content"],["end","vwaf.inspection.content"]]);assert.equal(traceWafSync({tracing:{startSpan(){return {end(){throw Error("end")}}}}},enabled,"core",()=>9),9)});
test("actual core-only enforcement preserves decision with tracing enabled",async()=>{const f=fixture(),env={...enabled,VYNALTH_WAF_MODE:"enforce",VYNALTH_WAF_HOSTS:"pedia.vynalthai.com"};const req=new Request("https://pedia.vynalthai.com/");const id="00000000-0000-4000-8000-000000000001";assert.equal(await enforceVynalthWaf(req,env,f.ctx,id),null);assert.deepEqual(f.events,[["start","vwaf.inspection.total"],["start","vwaf.inspection.core"],["end","vwaf.inspection.core"],["end","vwaf.inspection.total"]])});
test("uncovered host never emits spans",async()=>{const f=fixture();assert.equal(await enforceVynalthWaf(new Request("https://example.invalid/"),enabled,f.ctx,"test"),null);assert.deepEqual(f.events,[])});

const requestId="00000000-0000-4000-8000-000000000002";
function searchRequest(){
 const body=JSON.stringify({query:"Ordinary search"});
 return new Request("https://vynalthai.com/api/web-search",{method:"POST",headers:{"Content-Type":"application/json","Content-Length":String(new TextEncoder().encode(body).length)},body});
}
test("pilot request traverses four phases without changing benign decision or consuming original body",async()=>{
 const f=fixture(),admissions=[];
 const env={...enabled,VYNALTH_WAF_MODE:"enforce",VYNALTH_WAF_HOSTS:"vynalthai.com",VYNALTH_WAF_CONTENT_ENABLED:"true",VYNALTH_WAF_SCHEMA_MODE:"enforce",VWAF_EVENT_BUDGET:{async limit({key}){admissions.push(key);return {success:true}}}};
 const req=searchRequest();
 assert.equal(await enforceVynalthWaf(req,env,f.ctx,requestId),null);
 assert.equal(await req.text(),JSON.stringify({query:"Ordinary search"}));
 assert.equal(await enforceVynalthWaf(searchRequest(),{...env,VYNALTH_WAF_TRACING_ENABLED:"false"},f.ctx,requestId),null);
 assert.deepEqual(f.events,[["start","vwaf.inspection.total"],["start","vwaf.inspection.core"],["end","vwaf.inspection.core"],["start","vwaf.inspection.state"],["end","vwaf.inspection.state"],["start","vwaf.inspection.content"],["end","vwaf.inspection.content"],["end","vwaf.inspection.total"]]);
 assert.deepEqual(admissions,["content:vynalthai.com","content:vynalthai.com"]);
});
test("tracing failure does not bypass existing schema enforcement",async()=>{
 const body=JSON.stringify({prompt:"Ordinary image",aspectRatio:"unsupported"});
 const request=()=>new Request("https://vynalthai.com/api/ai/image",{method:"POST",headers:{"Content-Type":"application/json","Content-Length":String(new TextEncoder().encode(body).length)},body});
 const env={...enabled,VYNALTH_WAF_MODE:"enforce",VYNALTH_WAF_HOSTS:"vynalthai.com",VYNALTH_WAF_CONTENT_ENABLED:"true",VYNALTH_WAF_SCHEMA_MODE:"enforce",VWAF_EVENT_BUDGET:{async limit(){return {success:true}}}};
 const bad={tracing:{startSpan(){throw new Error("unavailable")}}};
 const a=await enforceVynalthWaf(request(),env,bad,requestId);
 const b=await enforceVynalthWaf(request(),{...env,VYNALTH_WAF_TRACING_ENABLED:"false"},{},requestId);
 assert.equal(a?.status,400);assert.equal(a.status,b.status);assert.deepEqual(await a.json(),await b.json());
});
