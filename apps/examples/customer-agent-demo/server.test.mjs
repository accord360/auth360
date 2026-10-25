import { test } from "node:test";
import assert from "node:assert/strict";
import { windowFor, sameTask } from "./server.mjs";
test("tool arguments cannot widen the Calendar window",()=>{
 const now=Date.now(), iso=n=>new Date(now+n).toISOString();
 assert.equal(windowFor(iso(1000),iso(2000),now).start,iso(1000));
 for(const [a,b] of [[-1,2000],[1000,1000],[1000,90000000],[1000,8*86400000]]) assert.throws(()=>windowFor(iso(a),iso(b),now));
 assert.throws(()=>windowFor("bad","bad",now));
});
test("callbacks remain bound to customer, session and conversation",()=>{
 const session={id:"session",subject:"customer",conversation:"conversation"};
 const p={session:"session",subject:"customer",conversation:"conversation",expires:Date.now()+1000};
 assert.equal(sameTask(p,session),true);
 for(const key of ["session","subject","conversation"]) assert.equal(sameTask({...p,[key]:"other"},session),false);
 assert.equal(sameTask({...p,expires:0},session),false);
});

test("independent RP login, same-task execution, replay and account mismatch", async () => {
  const {createServer}=await import("node:http");
  const {generateKeyPairSync,sign}=await import("node:crypto");
  const {createDemo}=await import("./server.mjs");
  const {publicKey,privateKey}=generateKeyPairSync("ec",{namedCurve:"P-256"});
  const jwk={...publicKey.export({format:"jwk"}),kid:"fixture",alg:"ES256"};
  const directory="11111111-1111-4111-8111-111111111111";
  let issuer, nonce, subject="customer-one", executions=0, revocations=0, deny=false, shortToken=false, renewals=0;
  const fixture=createServer(async(req,res)=>{
    res.setHeader("Content-Type","application/json");
    if(req.url.endsWith("/jwks")) return res.end(JSON.stringify({keys:[jwk]}));
    if(req.url.endsWith("/userinfo")) return res.end(JSON.stringify({sub:subject}));
    if(req.url.endsWith("/revoke")) {revocations++;return res.end("{}");}
    if(req.url.endsWith("/token")) {
      let body="";for await(const c of req)body+=c;
      const grant=new URLSearchParams(body);
      if(grant.get("grant_type")==="refresh_token") {
        assert.equal(grant.get("refresh_token"),"refresh-canary");
        renewals++;
        return res.end(JSON.stringify({token_type:"Bearer",access_token:"renewed-canary",refresh_token:"rotated-canary",expires_in:300}));
      }
      assert.equal(req.headers.authorization,"Basic "+Buffer.from("client:secret-canary").toString("base64"));
      const header=Buffer.from(JSON.stringify({alg:"ES256",kid:"fixture"})).toString("base64url");
      const claims=Buffer.from(JSON.stringify({iss:issuer,aud:"client",sub:subject,nonce,iat:Math.floor(Date.now()/1000),exp:Math.floor(Date.now()/1000)+300})).toString("base64url");
      const message=header+"."+claims;
      const signature=sign("sha256",Buffer.from(message),{key:privateKey,dsaEncoding:"ieee-p1363"}).toString("base64url");
      return res.end(JSON.stringify({token_type:"Bearer",access_token:"access-canary",expires_in:shortToken?0.001:300,...(shortToken?{refresh_token:"refresh-canary"}:{}),id_token:message+"."+signature}));
    }
    if(req.url.endsWith("/execute")){
      let body="";for await(const c of req)body+=c;
      const input=JSON.parse(body);
      assert.deepEqual(Object.keys(input).sort(),["action","end","operation_key","start"]);
      if(deny) {res.writeHead(403);return res.end("{}");}
      executions++;
      return res.end(JSON.stringify({outcome:"succeeded",busy:[]}));
    }
    res.writeHead(404);res.end("{}");
  });
  await new Promise(r=>fixture.listen(0,"127.0.0.1",r));
  issuer="http://127.0.0.1:"+fixture.address().port+"/directories/"+directory;
  // Reserve the demo port before constructing its trusted origin.
  const reserve=createServer();await new Promise(r=>reserve.listen(0,"127.0.0.1",r));
  const port=reserve.address().port;await new Promise(r=>reserve.close(r));
  const origin="http://127.0.0.1:"+port;
  const demo=await createDemo({DEMO_PUBLIC_ORIGIN:origin,DEMO_ISSUER:issuer,DEMO_CLIENT_ID:"client",DEMO_CLIENT_SECRET:"secret-canary",DEMO_CONNECTOR_ID:directory,DEMO_SCOPE:"calendar:availability"});
  await new Promise(r=>demo.listen(port,"127.0.0.1",r));
  try{
    const first=await fetch(origin);const cookie=first.headers.get("set-cookie").split(";")[0];
    const html=await first.text();const csrf=/name="csrf" value="([^"]+)"/.exec(html)[1];
    const post=(path,body)=>fetch(origin+path,{method:"POST",redirect:"manual",headers:{Origin:origin,Cookie:cookie,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({csrf,...body})});
    const callback=async(response)=>{
      const url=new URL(response.headers.get("location"));nonce=url.searchParams.get("nonce");
      return {url:origin+"/callback?code=fixture&state="+url.searchParams.get("state"), authorization:url};
    };
    const login=await callback(await post("/login",{}));
    assert.equal(login.authorization.searchParams.has("resource"),false);
    assert.equal((await fetch(login.url,{redirect:"manual",headers:{Cookie:cookie}})).status,303);
    const action={start:new Date(Date.now()+3600000).toISOString(),end:new Date(Date.now()+7200000).toISOString()};
    const connect=await callback(await post("/connect",action));
    assert.equal(connect.authorization.searchParams.get("resource"),issuer+"/agent-actions");
    assert.equal(connect.authorization.searchParams.get("scope"),"openid calendar:availability");
    assert.equal((await fetch(connect.url,{redirect:"manual",headers:{Cookie:cookie}})).status,303);
    assert.equal(executions,1);
    const returned=await (await fetch(origin,{headers:{Cookie:cookie}})).text();
    assert.match(returned,/Availability checked/);
    assert.doesNotMatch(returned,/access-canary|secret-canary|id_token/);
    const replay=await fetch(connect.url,{redirect:"manual",headers:{Cookie:cookie}});
    assert.equal(replay.status,303);assert.equal(replay.headers.get("location"),"/");
    assert.equal(executions,1);
    assert.equal((await post("/connect",action)).headers.get("location"),"/");
    assert.equal(executions,2); // Reuses only the server-held authority, without another consent.
    deny=true;
    assert.equal((await post("/connect",action)).status,400);
    assert.equal(executions,2); // Revocation is enforced online; cached tokens confer no authority.
    deny=false;
    const mismatch=await callback(await post("/connect",action));subject="customer-two";
    assert.equal((await fetch(mismatch.url,{redirect:"manual",headers:{Cookie:cookie}})).status,303);
    assert.equal(executions,2);assert.equal(revocations,3);
    const cancelled=await callback(await post("/connect",action));
    assert.equal((await fetch(cancelled.url.replace("code=fixture","error=access_denied"),{redirect:"manual",headers:{Cookie:cookie}})).status,303);
    assert.equal(executions,2);
    subject="customer-one";shortToken=true;
    const renewed=await callback(await post("/connect",action));
    assert.equal((await fetch(renewed.url,{redirect:"manual",headers:{Cookie:cookie}})).status,303);
    assert.equal(renewals,1);assert.equal(executions,3);
    const renewedHtml=await (await fetch(origin,{headers:{Cookie:cookie}})).text();
    assert.doesNotMatch(renewedHtml,/refresh-canary|rotated-canary|renewed-canary/);
    assert.equal((await post("/logout",{})).status,303);
    assert.equal(revocations,5); // Login, rejected access, mismatched access and rotated pair discarded.
    const forged=await fetch(origin+"/connect",{method:"POST",headers:{Origin:"https://foreign.test",Cookie:cookie},body:"csrf="+csrf});
    assert.equal(forged.status,400);
  }finally{await Promise.all([new Promise(r=>demo.close(r)),new Promise(r=>fixture.close(r))]);}
});
