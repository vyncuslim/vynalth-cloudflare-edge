/** Opt-in native tracing. No request-derived attributes, network calls or
 * application timers. Missing/failed tracing never changes a WAF decision.
 * Native span durations are elapsed telemetry, not proof of CPU time.
 */
const NAMES=Object.freeze({
 total:"vwaf.inspection.total",
 core:"vwaf.inspection.core",
 state:"vwaf.inspection.state",
 content:"vwaf.inspection.content"
});
const noop=()=>{};
export function startWafSpan(ctx,env,phase){
 if(env?.VYNALTH_WAF_TRACING_ENABLED!=="true"||!Object.hasOwn(NAMES,phase))return noop;
 let span;
 try{
  const tracing=ctx?.tracing;
  if(typeof tracing?.startSpan!=="function")return noop;
  span=tracing.startSpan(NAMES[phase]);
  if(typeof span?.end!=="function")return noop;
 }catch{return noop}
 let ended=false;
 return ()=>{
  if(ended)return;
  ended=true;
  try{span.end()}catch{/* Telemetry cannot interrupt enforcement. */}
 };
}
export function traceWafSync(ctx,env,phase,work){
 const end=startWafSpan(ctx,env,phase);
 try{return work()}finally{end()}
}
export async function traceWafAsync(ctx,env,phase,work){
 const end=startWafSpan(ctx,env,phase);
 try{return await work()}finally{end()}
}
