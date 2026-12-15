// Host-owned immutable capability allowlist. Decision-only preflight; not enforcement.
(() => {
  "use strict";
  const registry=window.AbudiToolRegistry, policy=window.AbudiToolCapabilityPolicy;
  if(typeof registry?.get!=="function"||typeof registry?.listTools!=="function"||
     typeof registry?.resolveServiceContracts!=="function"||
     typeof policy?.normalizeCapabilities!=="function") throw new Error("HOST_GRANT_DEPENDENCIES_NOT_READY");
  const grants=Object.freeze({
    "text-analyzer":["clipboard.write"],"base64":["clipboard.write"],
    "password-checker":["clipboard.write"],"password-generator":["crypto.random","clipboard.write"],
    "link-analyzer":["clipboard.write"],"url-parser":["clipboard.write"],
    "domain-extractor":["network.dns","crypto.digest","clipboard.write"],
    "url-codec":["clipboard.write"],"ip-analyzer":["clipboard.write"],
    "hash-generator":["crypto.digest","clipboard.write"],
    "file-hash-checker":["file.read","crypto.digest","clipboard.write"],
    "email-validator":["clipboard.write"]
  });
  const known=new Set(registry.listTools().map(x=>x.id)), approved=new Map();
  for(const [id,caps] of Object.entries(grants)){
    if(!known.has(id)) throw new Error("HOST_GRANT_POLICY_REFERENCES_UNKNOWN_TOOL");
    approved.set(id,policy.normalizeCapabilities(caps,"HOST_GRANT_POLICY_INVALID"));
  }
  function deny(toolId,code,required=[],hostApproved=[],missing=[],stale=[]){
    return Object.freeze({toolId,decision:"preflight-deny",allowed:false,code,
      requiredCapabilities:Object.freeze(required.slice()),
      hostApprovedCapabilities:Object.freeze(hostApproved.slice()),
      missingCapabilities:Object.freeze(missing.slice()),
      staleCapabilities:Object.freeze(stale.slice())});
  }
  function evaluatePreflight(toolId){
    if(arguments.length!==1||typeof toolId!=="string"||!/^[a-z][a-z0-9-]{1,63}$/.test(toolId))
      return deny(null,"HOST_GRANT_REQUEST_INVALID");
    const tool=registry.get(toolId);
    if(!tool||tool.kind!=="tool") return deny(toolId,"HOST_GRANT_TOOL_UNKNOWN");
    const hostApproved=approved.get(toolId);
    if(!hostApproved) return deny(toolId,"HOST_GRANT_CATALOGUE_ENTRY_MISSING");
    let required;
    try{
      const resolved=registry.resolveServiceContracts(toolId);
      if(resolved.status!=="contracts-compatible") return deny(toolId,"HOST_GRANT_SERVICE_CONTRACT_INVALID");
      const combined=[],seen=new Set();
      const append=caps=>{for(const cap of caps)if(!seen.has(cap)){seen.add(cap);combined.push(cap);}};
      append(tool.capabilities);
      for(const service of resolved.services) append(service.capabilities);
      required=policy.normalizeCapabilities(combined,"HOST_GRANT_REQUIRED_CAPABILITIES_INVALID");
    }catch{return deny(toolId,"HOST_GRANT_SERVICE_CONTRACT_INVALID");}
    const allow=new Set(hostApproved),need=new Set(required);
    const missing=required.filter(x=>!allow.has(x)),stale=hostApproved.filter(x=>!need.has(x));
    if(missing.length) return deny(toolId,"HOST_GRANT_CAPABILITY_NOT_APPROVED",required,hostApproved,missing,stale);
    if(stale.length) return deny(toolId,"HOST_GRANT_STALE_APPROVAL",required,hostApproved,missing,stale);
    return Object.freeze({toolId,decision:"preflight-pass",allowed:true,code:null,
      requiredCapabilities:Object.freeze(required.slice()),
      hostApprovedCapabilities:Object.freeze(hostApproved.slice()),
      missingCapabilities:Object.freeze([]),staleCapabilities:Object.freeze([])});
  }
  window.AbudiToolHostGrantCatalogue=Object.freeze({version:"1.0.0",mode:"preflight-only",evaluatePreflight});
})();
