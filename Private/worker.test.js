import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {handle} from "./routes.js";
const origin="https://manual.example.org";
const headers={"Cf-Access-Jwt-Assertion":"fixture",Origin:origin,"Content-Type":"application/json","X-Field-Session":"private"};
const env={PRIVATE_ORIGIN:origin,ACCESS_AUD:"aud",ALLOWED_EMAIL:"test@example.org",TEAM_DOMAIN:"https://example.cloudflareaccess.com",OPENAI_API_KEY:"fixture-key",QUESTIONS:{limit:async()=>({success:true})}};
const opts={identity:async()=>({email:env.ALLOWED_EMAIL}),manual:readFileSync("../Manual/index.html","utf8"),client:readFileSync("../Manual/assistant-client.txt","utf8")};
const post=(extra={},text="why is it slow?")=>new Request(origin+"/ask",{method:"POST",headers:{...headers,...extra},body:JSON.stringify({question:text})});
test("no API transport on Pages, only private copy injects it",async()=>{
 assert(!opts.manual.includes('fetch("/ask"'));
 assert(opts.manual.includes("connect-src 'none'"));
 const res=await handle(new Request(origin,{headers}),env,opts);
 const html=await res.text();
 assert(html.includes('fetch("/ask"')&&html.includes("connect-src 'self'"));
 assert(!html.includes(env.OPENAI_API_KEY));
 assert(!res.headers.has("Access-Control-Allow-Origin"));
});
test("reject missing configuration, wrong identity, missing token and GitHub origin",async()=>{
 for(const [req,e,o] of [[post(),{},opts],[post(),env,{...opts,identity:async()=>({email:"someone@example.org"})}],
 [post({"Cf-Access-Jwt-Assertion":""}),env,opts],[post({Origin:"https://doogalbeez.github.io"}),env,opts],
 [new Request(origin+"/ask",{method:"OPTIONS"}),env,opts],[post(),env,{...opts,identity:async()=>{throw Error()}}]]){
  assert.equal((await handle(req,e,o)).status,403);
 }
});
test("limit questions and send no files or inventory",async()=>{
 assert.equal((await handle(post({},"a".repeat(1601)),env,opts)).status,400);
 assert.equal((await handle(post(),{...env,QUESTIONS:{limit:async()=>({success:false})}},opts)).status,429);
 const r=await handle(post(),env,{...opts,send:async(url,req)=>{
  const body=JSON.parse(req.body);
  assert.equal(body.input,"why is it slow?");
  assert.equal(body.store,false);
  assert(!body.inventory);
  return Response.json({output:[{type:"message",content:[{type:"output_text",text:"ok"}]}]});
 }});
 assert.equal((await r.json()).answer,"ok");
});
test("model comes from settings, and a refusal says why",async()=>{
 let sent;
 const refuse=async(url,req)=>{sent=JSON.parse(req.body);return new Response("{}",{status:404})};
 const r=await handle(post(),{...env,OPENAI_MODEL:"example-model"},{...opts,send:refuse});
 assert.equal(sent.model,"example-model");
 assert.equal(r.status,502);
 assert.match((await r.json()).error,/OpenAI returned 404/);
});
