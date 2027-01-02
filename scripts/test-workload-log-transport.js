/* SPDX-License-Identifier: AGPL-3.0-only */
"use strict";
// Real native API closure + synthetic Fetch responses, no network or secrets.
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const app=fs.readFileSync("crates/ironcelld/web/app.js","utf8");
const fixture=app.replace("  window.IC = Object.freeze({",`  token="synthetic"; signedIn=true;
  sessionIdentity={role:"admin"}; window.__role=role=>sessionIdentity={role};
  window.IC = Object.freeze({`);
const window={location:{origin:"https://fixture.invalid"}};
let next,calls=[];
vm.runInNewContext(fixture,{window,document:{addEventListener(){}},AbortController,AbortSignal,URL,
    TextDecoder,TextEncoder,fetch:async(path,options)=>{calls.push([path,options]);return next()}});
const ok=(raw,status=200,contentType="application/json")=>()=>new Response(raw,{status,headers:{"content-type":contentType}});
const fail=error=>error?.name==="WorkloadLogResponseError";
(async()=>{
 const exact='{"name":"alpha","logs":"literal <img> \\u001b"}';
 next=ok(exact);
 const result=await window.IC.readWorkloadLogs("alpha");
 assert.equal(result.name,"alpha");assert.equal(result.logs,"literal <img> \x1b");
 assert.equal(calls[0][0],"/v1/containers/alpha/logs");
 assert.equal(calls[0][1].method,"GET");assert.equal(calls[0][1].cache,"no-store");
 assert.equal(calls[0][1].redirect,"error");assert.equal(calls[0][1].credentials,"omit");
 assert.equal(calls[0][1].mode,"same-origin");
 next=ok('{"logs":"","name":"alpha"}');assert.equal((await window.IC.readWorkloadLogs("alpha")).logs,"");
 for(const bad of [
   '{"name":"alpha","name":"alpha","logs":"x"}',
   '{"name":"alpha","na\\u006de":"alpha","logs":"x"}',
   '{"name":"alpha","logs":"x","lo\\u0067s":"hidden"}',
   '{"name":"alpha","logs":"x","extra":"hidden"}',
   '{"name":"alpha","logs":{"nested":"x"}}','{"name":"alpha","logs":null}',
   '{"name":"alpha","logs":[]}','{"name":"beta","logs":"wrong"}','{"name":"alpha"}',
   '{"name":"alpha","logs":"x",}','{"name":"alpha","logs":"x"} null',
   '{"name":"alpha","logs":"\\q"}','{"name":"alpha","logs":"unterminated}',
   '\ufeff'+exact, '{"name":"alpha","logs":"\x01"}',
   JSON.stringify({name:"alpha",logs:"x".repeat(1048576)}),
   JSON.stringify({name:"alpha",logs:"π".repeat(600000)})
 ]) {
   next=ok(bad);await assert.rejects(window.IC.readWorkloadLogs("alpha"),fail);
 }
 next=ok(JSON.stringify({name:"alpha",logs:"x".repeat(900000)}));
 assert.equal((await window.IC.readWorkloadLogs("alpha")).logs.length,900000);
 // Fatal UTF-8 through the actual bounded streaming reader.
 next=ok(new Uint8Array([0x7b,0xff,0x7d]));await assert.rejects(window.IC.readWorkloadLogs("alpha"),fail);
 for(const status of [201,202,206]) {next=ok(exact,status);await assert.rejects(window.IC.readWorkloadLogs("alpha"),fail)}
 next=()=>new Response(null,{status:204});await assert.rejects(window.IC.readWorkloadLogs("alpha"),fail);
 for(const type of ["text/plain","application/json; charset=utf-8","application/json, application/json","application/problem+json"]){
    next=ok(exact,200,type);await assert.rejects(window.IC.readWorkloadLogs("alpha"),fail);
 }
 next=()=>new Response(exact,{status:200,headers:{"content-type":""}});await assert.rejects(window.IC.readWorkloadLogs("alpha"),fail);
 next=ok('{"error":"raw synthetic"}',403);await assert.rejects(window.IC.readWorkloadLogs("alpha"),e=>e?.status===403&&!e.message.includes("raw synthetic"));
 const count=calls.length;
 window.__role("viewer");await assert.rejects(window.IC.readWorkloadLogs("alpha"),e=>e?.status===403);
 assert.equal(calls.length,count);
 window.__role("operator");next=ok(exact);assert.equal((await window.IC.readWorkloadLogs("alpha")).name,"alpha");
 await assert.rejects(window.IC.readWorkloadLogs("alpha/other"),fail);
 // Other routes have exactly their old policy; no global parser/status changes.
 next=ok('{"same":1,"same":2}',206,"text/plain");
 assert.equal((await window.IC.api("/v1/example")).same,2);
 console.log("Workload log transport exact 200/JSON, duplicate keys, bounds and role passed");
})().catch(error=>{console.error(error);process.exitCode=1;});
