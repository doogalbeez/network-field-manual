const headers={"Cache-Control":"private, no-store","Referrer-Policy":"no-referrer",
  "X-Frame-Options":"DENY","X-Content-Type-Options":"nosniff"};
const error=(status,text="Request unavailable")=>Response.json({error:text},{status,headers});

export async function handle(req,env,{identity,manual,client,send}){
  const url=new URL(req.url);
  if(!env.PRIVATE_ORIGIN || url.origin!==env.PRIVATE_ORIGIN || url.protocol!=="https:" ||
     url.hostname.endsWith(".github.io") || !env.ACCESS_AUD || !env.TEAM_DOMAIN ||
     !env.ALLOWED_EMAIL || !env.OPENAI_API_KEY || !env.QUESTIONS)return error(403);
  const page=req.method==="GET"&&url.pathname==="/";
  if(!page && (req.method!=="POST" || url.pathname!=="/ask" ||
     req.headers.get("Origin")!==url.origin || req.headers.get("X-Field-Session")!=="private" ||
     req.headers.get("Content-Type")!=="application/json"))return error(403);
  const jwt=req.headers.get("Cf-Access-Jwt-Assertion");
  if(!jwt)return error(403);
  try{
    const claims=await identity(jwt,env);
    if(!claims.email || claims.email.toLowerCase()!==env.ALLOWED_EMAIL.trim().toLowerCase())return error(403);
  }catch{return error(403)}
  if(page){
    const html=manual.replace("<head>",'<head><meta name="field-session" content="private">')
      .replace("connect-src 'none'","connect-src 'self'")
      .replace('const fieldAssist=null;',()=> "const fieldAssist="+client.trim()+";")
      .replace(/<link rel="(manifest|apple-touch-icon)"[^>]*>/g,"");
    return new Response(html,{headers:{...headers,"Content-Type":"text/html; charset=utf-8"}});
  }
  if(Number(req.headers.get("Content-Length"))>12000)return error(413);
  let question;
  try{
    const raw=await req.text();
    if(raw.length>12000)return error(413);
    question=JSON.parse(raw).question;
    if(typeof question!=="string" || !question.trim() || question.length>1600)return error(400);
  }catch{return error(400)}
  if(!(await env.QUESTIONS.limit({key:"owner"})).success)return error(429);
  try{
    const res=await send("https://api.openai.com/v1/responses",{
      method:"POST",redirect:"error",signal:AbortSignal.timeout(60000),
      headers:{Authorization:"Bearer "+env.OPENAI_API_KEY,"Content-Type":"application/json"},
      body:JSON.stringify({
        // Reasoning counts toward max_output_tokens, so leave room for the answer.
        model:env.OPENAI_MODEL||"gpt-6.1-terra",reasoning:{effort:"low"},store:false,max_output_tokens:4000,
        instructions:"Help an authorized network administrator investigate a symptom. Give concise, read-only checks, what the results mean and one clarifying question. Avoid secrets or destructive changes. You have no direct device access.",
        input:question.trim()
      })
    });
    if(!res.ok)return error(res.status===429?429:502,"OpenAI returned "+res.status+". Check the model name, API key and billing.");
    const result=await res.json();
    const answer=result.output.filter(m=>m.type==="message").flatMap(m=>m.content)
      .filter(c=>c.type==="output_text").map(c=>c.text).join("\n");
    return answer?Response.json({answer},{headers}):error(502);
  }catch{return error(502)}
}
