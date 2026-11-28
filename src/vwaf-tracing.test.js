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
