"use strict";
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const {JSDOM}=require("jsdom");
const root=path.join(__dirname,"..");
const html=fs.readFileSync(path.join(root,"index.html"),"utf8");
const policySource=fs.readFileSync(path.join(root,"tool-capability-policy-v1-0.js"),"utf8");
const registrySource=fs.readFileSync(path.join(root,"tool-registry-v1-0.js"),"utf8");
const grantSource=fs.readFileSync(path.join(root,"tool-host-grants-v1-0.js"),"utf8");
const expected={
 "text-analyzer":["clipboard.write"],"base64":["clipboard.write"],
 "password-checker":["clipboard.write"],"password-generator":["crypto.random","clipboard.write"],
 "link-analyzer":["clipboard.write"],"url-parser":["clipboard.write"],
 "domain-extractor":["network.dns","crypto.digest","clipboard.write"],
 "url-codec":["clipboard.write"],"ip-analyzer":["clipboard.write"],
 "hash-generator":["crypto.digest","clipboard.write"],
 "file-hash-checker":["file.read","crypto.digest","clipboard.write"],
 "email-validator":["clipboard.write"]
};
const dom=new JSDOM(html,{runScripts:"outside-only",url:"https://example.test/"});
try{
 assert.ok(html.indexOf("tool-capability-policy-v1-0.js")<html.indexOf("tool-registry-v1-0.js"));
 assert.ok(html.indexOf("tool-registry-v1-0.js")<html.indexOf("tool-host-grants-v1-0.js"));
 assert.ok(html.indexOf("tool-host-grants-v1-0.js")<html.indexOf("tool-contracts-v1-9.js"));
 const w=dom.window;w.eval(policySource);w.eval(registrySource);w.eval(grantSource);
 const registry=w.AbudiToolRegistry,catalogue=w.AbudiToolHostGrantCatalogue;
 assert.equal(catalogue.version,"1.0.0");
 assert.equal(catalogue.mode,"preflight-only");
 assert.equal(Object.isFrozen(catalogue),true);
 assert.equal(catalogue.evaluatePreflight.length,1);
 assert.equal(registry.listTools().length,12);
 for(const tool of registry.listTools()){
  const result=catalogue.evaluatePreflight(tool.id);
  assert.equal(result.allowed,true,tool.id);
  assert.equal(result.decision,"preflight-pass");
  assert.deepEqual(Array.from(result.requiredCapabilities),expected[tool.id]);
  assert.deepEqual(Array.from(result.hostApprovedCapabilities),expected[tool.id]);
  assert.deepEqual(Array.from(result.missingCapabilities),[]);
  assert.deepEqual(Array.from(result.staleCapabilities),[]);
  assert.equal(Object.isFrozen(result),true);
  assert.equal(Object.isFrozen(result.requiredCapabilities),true);
 }
 assert.equal(catalogue.evaluatePreflight("missing-tool").code,"HOST_GRANT_TOOL_UNKNOWN");
 assert.equal(catalogue.evaluatePreflight("dns-intelligence").code,"HOST_GRANT_TOOL_UNKNOWN");
 assert.equal(catalogue.evaluatePreflight(null).code,"HOST_GRANT_REQUEST_INVALID");
 assert.equal(catalogue.evaluatePreflight("text-analyzer",["file.write"]).code,"HOST_GRANT_REQUEST_INVALID");
 assert.throws(()=>catalogue.evaluatePreflight("password-generator").requiredCapabilities.push("file.write"),error=>error&&error.name==="TypeError");
 registry.registerTool({id:"unreviewed-tool",title:"Unreviewed",category:"text",keywords:["test"],mode:"inline",privacy:"local"});
 assert.equal(catalogue.evaluatePreflight("unreviewed-tool").allowed,false);
 assert.equal(catalogue.evaluatePreflight("unreviewed-tool").code,"HOST_GRANT_CATALOGUE_ENTRY_MISSING");
 assert.deepEqual(Object.keys(catalogue).sort(), ["evaluatePreflight","mode","version"]);
 function evaluateAgainstFakeRegistry(toolCapabilities, serviceResolution) {
  const isolated = new JSDOM("", {runScripts:"outside-only",url:"https://example.test/"});
  try {
   isolated.window.eval(policySource);
   isolated.window.AbudiToolRegistry = {
    listTools: () => Object.keys(expected).map(id => ({id})),
    get: id => id === "password-generator" ? {id,kind:"tool",capabilities:toolCapabilities} : {id,kind:"tool",capabilities:[]},
    resolveServiceContracts: () => serviceResolution
   };
   isolated.window.eval(grantSource);
   return isolated.window.AbudiToolHostGrantCatalogue.evaluatePreflight("password-generator");
  } finally { isolated.window.close(); }
 }
 const missingCapability = evaluateAgainstFakeRegistry(["crypto.random","file.write"], {
  status:"contracts-compatible",services:[{id:"clipboard",capabilities:["clipboard.write"]}]
 });
 assert.equal(missingCapability.allowed,false);
 assert.equal(missingCapability.code,"HOST_GRANT_CAPABILITY_NOT_APPROVED");
 assert.deepEqual(Array.from(missingCapability.missingCapabilities),["file.write"]);
 const staleApproval = evaluateAgainstFakeRegistry([], {
  status:"contracts-compatible",services:[{id:"clipboard",capabilities:["clipboard.write"]}]
 });
 assert.equal(staleApproval.allowed,false);
 assert.equal(staleApproval.code,"HOST_GRANT_STALE_APPROVAL");
 assert.deepEqual(Array.from(staleApproval.staleCapabilities),["crypto.random"]);
 const unavailableDependency = evaluateAgainstFakeRegistry(["crypto.random"], {
  status:"dependency-unavailable",services:[]
 });
 assert.equal(unavailableDependency.allowed,false);
 assert.equal(unavailableDependency.code,"HOST_GRANT_SERVICE_CONTRACT_INVALID");
 console.log("Host grant catalogue regression test: PASS");
}finally{dom.window.close();}
