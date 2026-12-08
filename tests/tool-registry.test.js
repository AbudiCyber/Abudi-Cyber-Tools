const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");

const root = path.join(__dirname, "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const source = fs.readFileSync(path.join(root, "tool-registry-v1-0.js"), "utf8");
const policySource = fs.readFileSync(path.join(root, "tool-capability-policy-v1-0.js"), "utf8");
assert.ok(html.includes("tool-capability-policy-v1-0.js?v=capability-policy-1-1-0"));
const dom = new JSDOM(html, { runScripts: "outside-only", url: "https://example.test/" });

try {
  const { window } = dom;
  window.eval(policySource);
  window.eval(source);
  const registry = window.AbudiToolRegistry;

  assert.ok(window.AbudiToolCapabilityPolicy);
  assert.equal(window.AbudiToolCapabilityPolicy.version, "1.1.0");
  assert.ok(registry);
  assert.equal(registry.version, "1.2.0");
  assert.equal(Object.isFrozen(registry), true);
  assert.equal(registry.listTools().length, 12);
  assert.equal(registry.listServices().length, 2);
  assert.equal(registry.listIds().length, 14);
  assert.equal(registry.listCategories().length, 5);
  assert.equal(registry.get("dns-intelligence").kind, "service");
  assert.deepEqual(Array.from(registry.get("dns-intelligence").capabilities), ["network.dns", "crypto.digest"]);
  assert.equal(registry.get("dns-intelligence").version, "1.0.0");
  assert.equal(registry.get("dns-intelligence").apiVersion, 1);
  assert.deepEqual(Array.from(registry.get("clipboard").capabilities), ["clipboard.write"]);
  assert.equal(registry.get("clipboard").version, "1.0.0");
  assert.equal(registry.get("clipboard").apiVersion, 1);
  assert.deepEqual(Array.from(registry.get("password-generator").capabilities), ["crypto.random"]);
  assert.deepEqual(
    Array.from(registry.get("text-analyzer").serviceDependencies, item => item.id),
    ["clipboard"]
  );
  assert.deepEqual(
    Array.from(registry.get("domain-extractor").serviceDependencies, item => [item.id, item.apiVersion]),
    [["dns-intelligence", 1], ["clipboard", 1]]
  );
  const domainServices = registry.resolveServiceContracts("domain-extractor");
  assert.equal(domainServices.status, "contracts-compatible");
  assert.equal(domainServices.serviceCount, 2);
  assert.equal(
    JSON.stringify(domainServices.services),
    JSON.stringify([
      {
        id: "dns-intelligence",
        version: "1.0.0",
        apiVersion: 1,
        privacy: "external-request",
        capabilities: ["network.dns", "crypto.digest"]
      },
      {
        id: "clipboard",
        version: "1.0.0",
        apiVersion: 1,
        privacy: "local",
        capabilities: ["clipboard.write"]
      }
    ])
  );
  assert.equal(Object.isFrozen(domainServices), true);
  assert.equal(Object.isFrozen(domainServices.services), true);
  assert.equal(Object.isFrozen(domainServices.services[0]), true);
  assert.throws(
    () => registry.resolveServiceContracts("not-registered"),
    error => error.message === "TOOL_REGISTRY_TOOL_UNKNOWN"
  );
  assert.equal(registry.listTools().every(tool =>
    tool.serviceDependencies.some(dependency => dependency.id === "clipboard")
  ), true, "Every built-in tool exposes its shared clipboard service dependency.");
  assert.equal(Object.isFrozen(registry.get("domain-extractor").serviceDependencies), true);
  assert.equal(registry.get("not-registered"), null);
  assert.equal(Object.isFrozen(registry.listTools()), true);
  assert.equal(Object.isFrozen(registry.get("text-analyzer").keywords), true);

  const domValidation = registry.validateDom(window.document);
  assert.deepEqual(
    { valid: domValidation.valid, toolCount: domValidation.toolCount },
    { valid: true, toolCount: 12 }
  );

  assert.equal(registry.searchTools("password").length, 2);
  assert.equal(registry.searchTools("sha-256", "hash").length, 2);
  assert.equal(registry.searchTools("dns").some(tool => tool.id === "domain-extractor"), true);
  assert.equal(registry.searchTools("password", "text").length, 0);

  assert.throws(
    () => registry.registerTool({
      id: "text-analyzer",
      title: "Duplicate",
      category: "text",
      keywords: ["duplicate"],
      mode: "inline",
      privacy: "local"
    }),
    error => error.message === "TOOL_REGISTRY_ID_DUPLICATE"
  );

  assert.throws(
    () => registry.registerTool({
      id: "unknown-category-tool",
      title: "Invalid category",
      category: "unknown",
      keywords: ["test"],
      mode: "inline",
      privacy: "local"
    }),
    error => error.message === "TOOL_REGISTRY_CATEGORY_UNKNOWN"
  );

  assert.throws(
    () => registry.registerTool({
      id: "unsafe-module", title: "Unsafe Module", category: "text",
      keywords: ["unsafe"], mode: "module", entrypoint: "../external.js",
      privacy: "remote-service", version: "1.0.0", apiVersion: 1,
      capabilities: ["ai.remote-inference"]
    }),
    error => error.message === "TOOL_REGISTRY_ENTRYPOINT_INVALID"
  );

  assert.throws(
    () => registry.registerTool({
      id: "missing-service-tool",
      title: "Missing Service Tool",
      category: "text",
      keywords: ["service"],
      mode: "inline",
      privacy: "local",
      serviceDependencies: [{ id: "not-registered-service", apiVersion: 1 }]
    }),
    error => error.message === "TOOL_REGISTRY_SERVICE_DEPENDENCY_UNKNOWN"
  );

  assert.throws(
    () => registry.registerTool({
      id: "duplicate-service-dependency",
      title: "Duplicate Dependency",
      category: "text",
      keywords: ["service"],
      mode: "inline",
      privacy: "local",
      serviceDependencies: [
        { id: "clipboard", apiVersion: 1 },
        { id: "clipboard", apiVersion: 1 }
      ]
    }),
    error => error.message === "TOOL_REGISTRY_SERVICE_DEPENDENCY_DUPLICATE"
  );

  assert.throws(
    () => registry.registerTool({
      id: "string-service-dependency",
      title: "String Dependency",
      category: "text",
      keywords: ["service"],
      mode: "inline",
      privacy: "local",
      serviceDependencies: ["clipboard"]
    }),
    error => error.message === "TOOL_REGISTRY_SERVICE_DEPENDENCY_INVALID"
  );

  assert.throws(
    () => registry.registerTool({
      id: "local-tool-external-service",
      title: "Local Tool with External Service",
      category: "text",
      keywords: ["privacy"],
      mode: "inline",
      privacy: "local",
      serviceDependencies: [{ id: "dns-intelligence", apiVersion: 1 }]
    }),
    error => error.message === "TOOL_REGISTRY_SERVICE_PRIVACY_CONFLICT"
  );

  registry.registerService({
    id: "remote-ai-service",
    title: "Remote AI Service",
    privacy: "remote-service",
    version: "1.0.0",
    apiVersion: 1,
    capabilities: ["ai.remote-inference"]
  });

  assert.throws(
    () => registry.registerTool({
      id: "external-tool-remote-service",
      title: "External Tool with Remote Service",
      category: "text",
      keywords: ["privacy"],
      mode: "inline",
      privacy: "external-request",
      capabilities: ["network.dns"],
      serviceDependencies: [{ id: "remote-ai-service", apiVersion: 1 }]
    }),
    error => error.message === "TOOL_REGISTRY_SERVICE_PRIVACY_CONFLICT"
  );

  assert.throws(
    () => registry.registerTool({
      id: "incompatible-service-api",
      title: "Incompatible Service API",
      category: "text",
      keywords: ["service"],
      mode: "inline",
      privacy: "local",
      serviceDependencies: [{ id: "clipboard", apiVersion: 2 }]
    }),
    error => error.message === "TOOL_REGISTRY_SERVICE_API_VERSION_INCOMPATIBLE"
  );

  assert.throws(
    () => registry.registerService({
      id: "unversioned-service",
      title: "Unversioned Service",
      privacy: "local",
      apiVersion: 1
    }),
    error => error.message === "TOOL_REGISTRY_SERVICE_VERSION_INVALID"
  );

  assert.throws(
    () => registry.registerService({
      id: "invalid-api-service",
      title: "Invalid API Service",
      privacy: "local",
      version: "1.0.0",
      apiVersion: 0
    }),
    error => error.message === "TOOL_REGISTRY_SERVICE_API_VERSION_INVALID"
  );

  assert.throws(
    () => registry.registerTool({
      id: "unversioned-module", title: "Unversioned Module", category: "text",
      keywords: ["module"], mode: "module", entrypoint: "tools/unversioned.js",
      privacy: "local"
    }),
    error => error.message === "TOOL_REGISTRY_MODULE_VERSION_INVALID"
  );

  assert.throws(
    () => registry.registerTool({
      id: "hidden-network-tool", title: "Hidden Network Tool", category: "text",
      keywords: ["network"], mode: "inline", privacy: "local",
      capabilities: ["network.http"]
    }),
    error => error.message === "TOOL_CAPABILITY_PRIVACY_CONFLICT"
  );

  assert.throws(
    () => registry.registerService({
      id: "undeclared-remote-service", title: "Undeclared Remote Service",
      privacy: "external-request"
    }),
    error => error.message === "TOOL_CAPABILITY_EXTERNAL_DECLARATION_REQUIRED"
  );

  registry.registerCategory({
    id: "ai",
    label: "AI",
    heading: "AI Tools",
    icon: "🤖",
    order: 60
  });
  const aiTool = registry.registerTool({
    id: "ai-assistant",
    title: "AI Assistant",
    category: "ai",
    keywords: ["ai", "assistant", "explain", "summarize"],
    mode: "module",
    entrypoint: "tools/ai-assistant.js",
    version: "1.0.0",
    apiVersion: 1,
    privacy: "remote-service",
    capabilities: ["ai.remote-inference"]
  });
  assert.equal(aiTool.id, "ai-assistant");
  assert.equal(aiTool.entrypoint, "tools/ai-assistant.js");
  assert.equal(aiTool.version, "1.0.0");
  assert.equal(aiTool.apiVersion, 1);
  assert.deepEqual(Array.from(aiTool.capabilities), ["ai.remote-inference"]);
  assert.equal(registry.has("ai-assistant"), true);
  assert.equal(Object.isFrozen(aiTool), true);
  assert.equal(registry.listCategories().some(category => category.id === "ai"), true);

  assert.throws(
    () => registry.validateDom(window.document),
    error => error.message === "TOOL_REGISTRY_CARD_MISSING"
  );

  const mount = window.document.getElementById("toolMount");
  assert.ok(mount, "The host page must expose a stable mount point for future modules.");
  const aiCard = window.document.createElement("section");
  aiCard.className = "card tool-card";
  aiCard.dataset.toolId = "ai-assistant";
  aiCard.dataset.category = "ai";
  mount.appendChild(aiCard);

  const expandedValidation = registry.validateDom(window.document);
  assert.equal(expandedValidation.toolCount, 13);
  assert.equal(expandedValidation.categoryCount, 6);

  const base64Card = window.document.querySelector('[data-tool-id="base64"]');
  const originalCategory = base64Card.dataset.category;
  base64Card.dataset.category = "password";
  assert.throws(
    () => registry.validateDom(window.document),
    error => error.message === "TOOL_REGISTRY_CARD_CATEGORY_MISMATCH"
  );
  base64Card.dataset.category = originalCategory;

  const duplicateCard = aiCard.cloneNode(true);
  mount.appendChild(duplicateCard);
  assert.throws(
    () => registry.validateDom(window.document),
    error => error.message === "TOOL_REGISTRY_CARD_DUPLICATE"
  );

  // Add the valid privacy hierarchy fixture after DOM/catalogue invariants,
  // so it cannot accidentally invalidate the earlier card-count assertions.
  const remoteTool = registry.registerTool({
    id: "remote-tool-external-dependency",
    title: "Remote Tool with External Dependency",
    category: "text",
    keywords: ["privacy"],
    mode: "inline",
    privacy: "remote-service",
    capabilities: ["ai.remote-inference"],
    serviceDependencies: [{ id: "dns-intelligence", apiVersion: 1 }]
  });
  assert.deepEqual(
    Array.from(remoteTool.serviceDependencies, dependency => dependency.id),
    ["dns-intelligence"],
    "A remote-service declaration may disclose a lower-level external-request dependency."
  );
} finally {
  dom.window.close();
}

console.log("Tool registry contract regression test: PASS");
