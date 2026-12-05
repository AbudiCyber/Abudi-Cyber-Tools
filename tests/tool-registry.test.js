const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");

const root = path.join(__dirname, "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const source = fs.readFileSync(path.join(root, "tool-registry-v1-0.js"), "utf8");
const dom = new JSDOM(html, { runScripts: "outside-only", url: "https://example.test/" });

try {
  const { window } = dom;
  window.eval(source);
  const registry = window.AbudiToolRegistry;

  assert.ok(registry);
  assert.equal(registry.version, "1.0.0");
  assert.equal(Object.isFrozen(registry), true);
  assert.equal(registry.listTools().length, 12);
  assert.equal(registry.listServices().length, 2);
  assert.equal(registry.listIds().length, 14);
  assert.equal(registry.listCategories().length, 5);
  assert.equal(registry.get("dns-intelligence").kind, "service");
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
      id: "unsafe-module",
      title: "Unsafe Module",
      category: "text",
      keywords: ["unsafe"],
      mode: "module",
      entrypoint: "../external.js",
      privacy: "remote-service"
    }),
    error => error.message === "TOOL_REGISTRY_ENTRYPOINT_INVALID"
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
    privacy: "remote-service"
  });
  assert.equal(aiTool.id, "ai-assistant");
  assert.equal(aiTool.entrypoint, "tools/ai-assistant.js");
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
  mount.appendChild(aiCard);

  const expandedValidation = registry.validateDom(window.document);
  assert.equal(expandedValidation.toolCount, 13);
  assert.equal(expandedValidation.categoryCount, 6);

  const duplicateCard = aiCard.cloneNode(true);
  mount.appendChild(duplicateCard);
  assert.throws(
    () => registry.validateDom(window.document),
    error => error.message === "TOOL_REGISTRY_CARD_DUPLICATE"
  );
} finally {
  dom.window.close();
}

console.log("Tool registry contract regression test: PASS");
