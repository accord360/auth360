/** Deterministic relying-party demo. Provider credentials never enter this process. */
import { createServer } from "node:http";
import { randomBytes, createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const random = () => randomBytes(32).toString("base64url");
const escape = (s) => String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
export function windowFor(start, end, now = Date.now()) {
  const a=Date.parse(start), b=Date.parse(end);
  if (!Number.isFinite(a)||!Number.isFinite(b)||a<now||b<=a||b-a>86400000||b>now+7*86400000) throw Error("invalid_window");
  return { start:new Date(a).toISOString(), end:new Date(b).toISOString() };
}
export function sameTask(pending, session) {
  return pending.session === session.id && pending.subject === session.subject &&
    pending.conversation === session.conversation && pending.expires > Date.now();
}
export async function createDemo(env=process.env) {
  const origin=new URL(env.DEMO_PUBLIC_ORIGIN||"http://localhost:3022").origin;
  const issuer=new URL(env.DEMO_ISSUER);
  if (!/^\/directories\/[0-9a-f-]{36}$/.test(issuer.pathname)) throw Error("Invalid directory issuer");
  const internal=new URL(env.DEMO_API_URL||issuer.origin);
  const directory=issuer.pathname.split("/").at(-1);
  const client=env.DEMO_CLIENT_ID;
  const secret=env.DEMO_CLIENT_SECRET_FILE ? readFileSync(env.DEMO_CLIENT_SECRET_FILE,"utf8").trim() : env.DEMO_CLIENT_SECRET;
  const connector=env.DEMO_CONNECTOR_ID, scope=env.DEMO_SCOPE;
  if (!client||!secret||!connector||!scope) throw Error("Configure demo client, secret, connector and scope");
  const audience=issuer.href+"/agent-actions";
  const callback=origin+"/callback";
  const sessions=new Map(), pending=new Map();
  async function request(path, options={}) {
    const response=await fetch(new URL(path,internal), {...options,redirect:"error",signal:AbortSignal.timeout(10000)});
    const chunks=[];let length=0;
    for await(const chunk of response.body) {
      length+=chunk.byteLength;
      if(length>65536) throw Error("response_too_large");
      chunks.push(chunk);
    }
    const bytes=Buffer.concat(chunks);
    if(!response.ok) {const error=Error("request_failed");error.status=response.status;throw error;}
    return bytes.byteLength ? JSON.parse(Buffer.from(bytes).toString()) : {};
  }
  const basic="Basic "+Buffer.from(encodeURIComponent(client)+":"+encodeURIComponent(secret)).toString("base64");
  const protocol=(name, body)=>request(issuer.pathname+"/oauth/"+name,{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded",Authorization:basic},body:new URLSearchParams(body)});
  async function revoke(tokens) {
    for(const token of [tokens?.access_token,tokens?.refresh_token].filter(Boolean)) {
      try {await protocol("revoke",{token});} catch { /* Local session still discards authority. */ }
    }
  }
  async function identity(tokens, nonce) {
    if(tokens.token_type!=="Bearer"||typeof tokens.id_token!=="string"||typeof tokens.access_token!=="string") throw Error("invalid_token");
    const parts=tokens.id_token.split(".");
    if(parts.length!==3) throw Error("invalid_token");
    const header=JSON.parse(Buffer.from(parts[0],"base64url")), claims=JSON.parse(Buffer.from(parts[1],"base64url"));
    if(!["RS256","ES256","EdDSA"].includes(header.alg)||typeof header.kid!=="string") throw Error("invalid_token");
    const jwks=await request(issuer.pathname+"/jwks");
    const key=jwks.keys.find(k=>k.kid===header.kid && (!k.alg||k.alg===header.alg));
    if(!key) throw Error("invalid_token");
    const publicKey=createPublicKey({key,format:"jwk"});
    if(!verify(header.alg==="EdDSA"?null:"sha256",Buffer.from(parts[0]+"."+parts[1]),{key:publicKey,dsaEncoding:"ieee-p1363"},Buffer.from(parts[2],"base64url"))) throw Error("invalid_token");
    const now=Date.now()/1000;
    if(claims.iss!==issuer.href||!(Array.isArray(claims.aud)?claims.aud.includes(client):claims.aud===client)||claims.nonce!==nonce||typeof claims.exp!=="number"||claims.exp<=now||typeof claims.sub!=="string"||!claims.sub||claims.iat>now+60||(claims.azp&&claims.azp!==client)) throw Error("invalid_token");
    const info=await request(issuer.pathname+"/oidc/userinfo",{headers:{Authorization:"Bearer "+tokens.access_token}});
    if(info.sub!==claims.sub) throw Error("invalid_subject");
    return claims.sub;
  }
  function retain(s, tokens) {
    if(tokens.token_type!=="Bearer" || typeof tokens.access_token!=="string" ||
       !Number.isFinite(tokens.expires_in) || tokens.expires_in<=0) throw Error("invalid_token");
    s.authority={tokens,expires:Math.min(s.expires,Date.now()+tokens.expires_in*1000)};
  }
  async function execute(s, action, operation) {
    const authority=s.authority, subject=s.subject, conversation=s.conversation;
    const current=()=>sessions.get(s.id)===s && s.subject===subject && s.conversation===conversation && s.expires>Date.now();
    if(!authority) throw Error("connection_required");
    if(authority.expires<=Date.now()+5000) {
      if(!authority.tokens.refresh_token) {
        delete s.authority;await revoke(authority.tokens);throw Error("connection_required");
      }
      // Consume locally before the exchange: an uncertain rotating refresh is never replayed.
      delete s.authority;
      let renewed;
      try {
        renewed=await protocol("token",{grant_type:"refresh_token",refresh_token:authority.tokens.refresh_token});
        const info=await request(issuer.pathname+"/oidc/userinfo",{headers:{Authorization:"Bearer "+renewed.access_token}});
        if(info.sub!==s.subject) throw Error("account_mismatch");
        if(!current()) throw Error("changed_session");
        retain(s,renewed);
      } catch(error) {await revoke(renewed);await revoke(authority.tokens);throw error;}
    }
    try {
      const result=await request("/v1/identity-directories/"+directory+"/agent-actions/execute",{
        method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+s.authority.tokens.access_token},
        body:JSON.stringify({action:"calendar.availability.read",operation_key:operation,...action}),
      });
      if(!current()) throw Error("changed_session");
      s.message=result.outcome==="succeeded" ? "Availability checked. Busy intervals: "+JSON.stringify(result.busy) :
        "The action was not confirmed. Check Agent access before starting another request.";
    } catch(error) {
      if([401,403].includes(error.status)) {const tokens=s.authority?.tokens;delete s.authority;await revoke(tokens);}
      throw error;
    }
  }
  function page(s, message="") {
    const start=new Date(Date.now()+3600000).toISOString(), end=new Date(Date.now()+7200000).toISOString();
    return '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Calendar agent demo</title><body><main><h1>Calendar assistant</h1><p>Deterministic demo: check primary Calendar busy times. No language model is used.</p>'+
      (message?'<p role="status">'+escape(message)+'</p>':"")+
      (s.subject?'<p>Signed in to your agent account. Calendar access needs separate consent.</p><form method="post" action="/connect"><input type="hidden" name="csrf" value="'+s.csrf+'"><label>Start (UTC)<input required name="start" value="'+start+'"></label><label>End (UTC)<input required name="end" value="'+end+'"></label><button>'+(s.authority?"Check availability":"Connect Google Calendar and check availability")+'</button></form><p>Only busy intervals return to this conversation; no event titles or descriptions. Approval is limited to its expiry and call budget.</p><form method="post" action="/logout"><input type="hidden" name="csrf" value="'+s.csrf+'"><button>Sign out</button></form>':
      '<form method="post" action="/login"><input type="hidden" name="csrf" value="'+s.csrf+'"><button>Sign in to the agent</button></form>')+
      '</main></body></html>';
  }
  function authorize(s, kind, action) {
    if(pending.size>=1000) throw Error("capacity");
    const state=random(), verifier=random(), nonce=random();
    pending.set(state,{session:s.id,subject:s.subject,conversation:s.conversation,kind,action,verifier,nonce,expires:Date.now()+600000});
    const url=new URL(issuer.href+"/oauth/authorize");
    url.search=new URLSearchParams({client_id:client,redirect_uri:callback,response_type:"code",scope:kind==="login"?"openid profile email":"openid "+scope,state,nonce,code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",...(kind==="connect"?{resource:audience,connector_id:connector}:{})}).toString();
    return url.href;
  }
  return createServer(async(req,res)=>{
    res.setHeader("Cache-Control","no-store");
    res.setHeader("Referrer-Policy","no-referrer");
    res.setHeader("X-Content-Type-Options","nosniff");
    res.setHeader("Content-Security-Policy","default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
    let activeSession;
    try {
      const url=new URL(req.url,origin);
      if(url.pathname==="/health/ready"){res.end("ready");return;}
      for(const [k,v] of pending) if(v.expires<=Date.now()) pending.delete(k);
      for(const [k,v] of sessions) if(v.expires<=Date.now()) {sessions.delete(k);await revoke(v.authority?.tokens);}
      const sid=(req.headers.cookie||"").split(";").map(s=>s.trim()).find(s=>s.startsWith("agent_demo="))?.slice(11);
      let s=sessions.get(sid);
      if(!s) {
        if(sessions.size>=1000) throw Error("capacity");
        s={id:random(),csrf:random(),conversation:random(),subject:null,expires:Date.now()+3600000};
        sessions.set(s.id,s);
        res.setHeader("Set-Cookie","agent_demo="+s.id+"; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600"+(origin.startsWith("https:")?"; Secure":""));
      }
      activeSession=s;
      const redirect=location=>{res.writeHead(303,{Location:location});res.end();};
      if(req.method==="POST") {
        if(req.headers.origin!==origin) throw Error("origin");
        let body=""; for await(const chunk of req){body+=chunk;if(Buffer.byteLength(body)>4096) throw Error("body");}
        const form=new URLSearchParams(body);
        if(form.get("csrf")!==s.csrf) throw Error("csrf");
        if(url.pathname==="/login") {
          await revoke(s.authority?.tokens);delete s.authority;
          s.subject=null;s.conversation=random();
          return redirect(authorize(s,"login"));
        }
        if(url.pathname==="/logout"){sessions.delete(s.id);await revoke(s.authority?.tokens);return redirect("/");}
        if(url.pathname==="/connect"&&s.subject) {
          const action=windowFor(form.get("start"),form.get("end"));
          if(s.authority) {await execute(s,action,random());return redirect("/");}
          return redirect(authorize(s,"connect",action));
        }
        throw Error("invalid_action");
      }
      if(url.pathname==="/callback") {
        const state=url.searchParams.get("state"), p=pending.get(state);
        pending.delete(state);
        if(!p||!sameTask(p,s)||url.searchParams.has("error")||!url.searchParams.get("code")) throw Error("callback");
        let tokens;
        try {
          tokens=await protocol("token",{grant_type:"authorization_code",code:url.searchParams.get("code"),redirect_uri:callback,code_verifier:p.verifier});
          const sub=await identity(tokens,p.nonce);
          if(sessions.get(s.id)!==s || !sameTask(p,s)) throw Error("changed_session");
          if(p.kind==="login") { s.subject=sub;s.conversation=random(); return redirect("/"); }
          if(sub!==s.subject) throw Error("account_mismatch");
          const action=windowFor(p.action.start,p.action.end);
          retain(s,tokens);
          tokens=undefined; // Authority stays server-side for subsequent explicit customer requests.
          await execute(s,action,state);
          return redirect("/");
        } finally {await revoke(tokens);}
      }
      if(url.pathname!=="/"){res.writeHead(404);res.end("Not found");return;}
      res.setHeader("Content-Type","text/html; charset=utf-8");
      const message=s.message;delete s.message;
      res.end(page(s,message));
    } catch {
      if(new URL(req.url,origin).pathname==="/callback" && activeSession) {
        activeSession.message="Authorization was declined, expired or could not be verified. No automatic retry was made. Check Agent access and your application permissions before trying again.";
        res.writeHead(303,{Location:"/"});res.end();return;
      }
      res.writeHead(400,{"Content-Type":"text/html; charset=utf-8"});
      res.end('<!doctype html><title>Action not completed</title><h1>Action not completed</h1><p>The request expired, was declined, or access is unavailable. Sign in with the same customer account, check application assignment and scope permissions, and review Agent access. Do not retry an uncertain action automatically.</p><a href="/">Return to your conversation</a>');
    }
  });
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  const server=await createDemo();
  server.listen(Number(process.env.PORT||3022),"0.0.0.0");
  process.on("SIGTERM",()=>server.close());
}
