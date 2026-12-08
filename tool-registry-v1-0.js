// Abudi Cyber Tools - Tool Registry v1.0
// Stable metadata and registration contracts for built-in and future tool modules.
(() => {
  "use strict";

  const VERSION = "1.2.0";
  const ID_PATTERN = /^[a-z][a-z0-9-]{1,63}$/;
  const capabilityPolicy = window.AbudiToolCapabilityPolicy;
  if (typeof capabilityPolicy?.validateDeclaration !== "function") {
    throw new Error("TOOL_CAPABILITY_POLICY_NOT_READY");
  }
  const TOOL_MODES = new Set(["inline", "page", "module"]);
  const MODULE_API_VERSION = 1;
  const MODULE_VERSION_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
  const categories = new Map();
  const tools = new Map();
  const services = new Map();

  function assertRecord(value, code) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new TypeError(code);
    }
  }

  function assertId(id) {
    if (typeof id !== "string" || !ID_PATTERN.test(id)) {
      throw new TypeError("TOOL_REGISTRY_ID_INVALID");
    }
    return id;
  }

  function registerCategory(definition) {
    assertRecord(definition, "TOOL_REGISTRY_CATEGORY_INVALID");
    const id = assertId(definition.id);
    if (categories.has(id)) throw new TypeError("TOOL_REGISTRY_CATEGORY_DUPLICATE");

    const label = typeof definition.label === "string" ? definition.label.trim() : "";
    const heading = typeof definition.heading === "string" ? definition.heading.trim() : "";
    const icon = typeof definition.icon === "string" ? definition.icon.trim() : "";
    const order = definition.order;

    if (!label || label.length > 40 || !heading || heading.length > 64 ||
        !icon || icon.length > 8 || !Number.isSafeInteger(order) || order < 0) {
      throw new TypeError("TOOL_REGISTRY_CATEGORY_INVALID");
    }

    const category = Object.freeze({ id, label, heading, icon, order });
    categories.set(id, category);
    return category;
  }

  function normalizeKeywords(keywords) {
    if (!Array.isArray(keywords) || keywords.length === 0 || keywords.length > 40) {
      throw new TypeError("TOOL_REGISTRY_KEYWORDS_INVALID");
    }

    const normalized = [];
    const seen = new Set();

    for (const keyword of keywords) {
      if (typeof keyword !== "string") {
        throw new TypeError("TOOL_REGISTRY_KEYWORD_INVALID");
      }

      const value = keyword.trim().toLowerCase();
      if (!value || value.length > 48) {
        throw new TypeError("TOOL_REGISTRY_KEYWORD_INVALID");
      }
      if (!seen.has(value)) {
        seen.add(value);
        normalized.push(value);
      }
    }

    if (normalized.length === 0) {
      throw new TypeError("TOOL_REGISTRY_KEYWORDS_INVALID");
    }
    return Object.freeze(normalized);
  }

  const PRIVACY_DISCLOSURE_LEVEL = Object.freeze({
    local: 0,
    "external-request": 1,
    "remote-service": 2
  });

  function normalizeServiceDependencies(value, toolPrivacy) {
    if (value === undefined) return Object.freeze([]);
    if (!Array.isArray(value) || value.length > 32) {
      throw new TypeError("TOOL_REGISTRY_SERVICE_DEPENDENCIES_INVALID");
    }

    const normalized = [];
    const seen = new Set();
    for (const dependency of value) {
      assertRecord(dependency, "TOOL_REGISTRY_SERVICE_DEPENDENCY_INVALID");
      const keys = Object.keys(dependency);
      if (keys.some(key => key !== "id" && key !== "apiVersion") ||
          keys.length !== 2) {
        throw new TypeError("TOOL_REGISTRY_SERVICE_DEPENDENCY_INVALID");
      }

      const id = assertId(dependency.id);
      if (!Number.isSafeInteger(dependency.apiVersion) ||
          dependency.apiVersion < 1) {
        throw new TypeError("TOOL_REGISTRY_SERVICE_API_VERSION_INVALID");
      }
      if (seen.has(id)) {
        throw new TypeError("TOOL_REGISTRY_SERVICE_DEPENDENCY_DUPLICATE");
      }
      const service = services.get(id);
      if (!service) {
        throw new TypeError("TOOL_REGISTRY_SERVICE_DEPENDENCY_UNKNOWN");
      }
      if (service.apiVersion !== dependency.apiVersion) {
        throw new TypeError("TOOL_REGISTRY_SERVICE_API_VERSION_INCOMPATIBLE");
      }
      if (
        PRIVACY_DISCLOSURE_LEVEL[toolPrivacy] <
        PRIVACY_DISCLOSURE_LEVEL[service.privacy]
      ) {
        throw new TypeError("TOOL_REGISTRY_SERVICE_PRIVACY_CONFLICT");
      }

      seen.add(id);
      normalized.push(Object.freeze({ id, apiVersion: dependency.apiVersion }));
    }
    return Object.freeze(normalized);
  }

  function registerTool(definition) {
    assertRecord(definition, "TOOL_REGISTRY_TOOL_INVALID");
    const id = assertId(definition.id);

    if (tools.has(id) || services.has(id)) {
      throw new TypeError("TOOL_REGISTRY_ID_DUPLICATE");
    }

    const title = typeof definition.title === "string" ? definition.title.trim() : "";
    const categoryId = assertId(definition.category);
    const category = categories.get(categoryId);
    const mode = definition.mode;
    const privacy = definition.privacy;
    const keywords = normalizeKeywords(definition.keywords);
    const capabilities = capabilityPolicy.validateDeclaration(
      privacy,
      definition.capabilities === undefined ? [] : definition.capabilities
    );
    const serviceDependencies = normalizeServiceDependencies(definition.serviceDependencies, privacy);

    if (!title || title.length > 80 || !category) {
      throw new TypeError(category ? "TOOL_REGISTRY_TOOL_INVALID" : "TOOL_REGISTRY_CATEGORY_UNKNOWN");
    }
    if (!TOOL_MODES.has(mode)) {
      throw new TypeError("TOOL_REGISTRY_MODE_INVALID");
    }

    const descriptor = {
      id, kind: "tool", title, category: categoryId, keywords, mode, privacy,
      capabilities, serviceDependencies
    };

    if (mode === "page") {
      const route = definition.route;
      if (typeof route !== "string" || !/^[a-z0-9][a-z0-9/_-]*\.html$/.test(route) || route.includes("..")) {
        throw new TypeError("TOOL_REGISTRY_ROUTE_INVALID");
      }
      descriptor.route = route;
    } else if (mode === "module") {
      const entrypoint = definition.entrypoint;
      if (typeof entrypoint !== "string" ||
          !/^tools\/[a-z0-9][a-z0-9/_-]*\.js$/.test(entrypoint) ||
          entrypoint.includes("..")) {
        throw new TypeError("TOOL_REGISTRY_ENTRYPOINT_INVALID");
      }
      if (typeof definition.version !== "string" ||
          definition.version.length > 64 ||
          !MODULE_VERSION_PATTERN.test(definition.version) ||
          definition.apiVersion !== MODULE_API_VERSION) {
        throw new TypeError("TOOL_REGISTRY_MODULE_VERSION_INVALID");
      }
      descriptor.entrypoint = entrypoint;
      descriptor.version = definition.version;
      descriptor.apiVersion = definition.apiVersion;
    } else if (
      definition.route !== undefined ||
      definition.entrypoint !== undefined ||
      definition.version !== undefined ||
      definition.apiVersion !== undefined
    ) {
      throw new TypeError("TOOL_REGISTRY_MODE_METADATA_INVALID");
    }

    const frozen = Object.freeze(descriptor);
    tools.set(id, frozen);
    return frozen;
  }

  function registerService(definition) {
    assertRecord(definition, "TOOL_REGISTRY_SERVICE_INVALID");
    const id = assertId(definition.id);

    if (tools.has(id) || services.has(id)) {
      throw new TypeError("TOOL_REGISTRY_ID_DUPLICATE");
    }

    const title = typeof definition.title === "string" ? definition.title.trim() : "";
    const privacy = definition.privacy;
    const capabilities = capabilityPolicy.validateDeclaration(
      privacy,
      definition.capabilities === undefined ? [] : definition.capabilities
    );

    if (!title || title.length > 80) {
      throw new TypeError("TOOL_REGISTRY_SERVICE_INVALID");
    }

    if (typeof definition.version !== "string" ||
        definition.version.length > 64 ||
        !MODULE_VERSION_PATTERN.test(definition.version)) {
      throw new TypeError("TOOL_REGISTRY_SERVICE_VERSION_INVALID");
    }
    if (!Number.isSafeInteger(definition.apiVersion) ||
        definition.apiVersion < 1) {
      throw new TypeError("TOOL_REGISTRY_SERVICE_API_VERSION_INVALID");
    }

    const descriptor = Object.freeze({
      id, kind: "service", title, privacy, version: definition.version,
      apiVersion: definition.apiVersion, capabilities
    });
    services.set(id, descriptor);
    return descriptor;
  }

  function resolveServiceContracts(toolId) {
    const id = assertId(toolId);
    const tool = tools.get(id);
    if (!tool) {
      throw new TypeError("TOOL_REGISTRY_TOOL_UNKNOWN");
    }

    const resolved = tool.serviceDependencies.map(requirement => {
      const service = services.get(requirement.id);
      if (!service) {
        throw new Error("TOOL_REGISTRY_SERVICE_DEPENDENCY_UNKNOWN");
      }
      if (service.apiVersion !== requirement.apiVersion) {
        throw new Error("TOOL_REGISTRY_SERVICE_API_VERSION_INCOMPATIBLE");
      }
      return Object.freeze({
        id: service.id,
        version: service.version,
        apiVersion: service.apiVersion,
        privacy: service.privacy,
        capabilities: service.capabilities
      });
    });

    return Object.freeze({
      toolId: id,
      status: "contracts-compatible",
      serviceCount: resolved.length,
      services: Object.freeze(resolved)
    });
  }

  function get(id) {
    return tools.get(id) || services.get(id) || null;
  }

  function has(id) {
    return tools.has(id) || services.has(id);
  }

  function listTools() {
    return Object.freeze(Array.from(tools.values()));
  }

  function listServices() {
    return Object.freeze(Array.from(services.values()));
  }

  function listIds() {
    return Object.freeze([...tools.keys(), ...services.keys()]);
  }

  function listCategories() {
    const active = new Set(Array.from(tools.values(), tool => tool.category));
    return Object.freeze(
      Array.from(categories.values())
        .filter(category => active.has(category.id))
        .sort((a, b) => a.order - b.order)
    );
  }

  function searchTools(query = "", category = "all") {
    const normalizedQuery = typeof query === "string" ? query.trim().toLowerCase() : "";
    const normalizedCategory = category === undefined ? "all" : category;

    if (typeof normalizedCategory !== "string" ||
        (normalizedCategory !== "all" && !categories.has(normalizedCategory))) {
      throw new TypeError("TOOL_REGISTRY_FILTER_INVALID");
    }

    return Object.freeze(
      Array.from(tools.values()).filter(tool => {
        const categoryMatches = normalizedCategory === "all" || tool.category === normalizedCategory;
        const corpus = [tool.id, tool.title, ...tool.keywords].join(" ").toLowerCase();
        return categoryMatches && (!normalizedQuery || corpus.includes(normalizedQuery));
      })
    );
  }

  function validateDom(root = document) {
    if (!root || typeof root.querySelectorAll !== "function") {
      throw new TypeError("TOOL_REGISTRY_ROOT_INVALID");
    }

    const cards = Array.from(root.querySelectorAll(".tool-card"));
    const seen = new Map();

    for (const card of cards) {
      const id = card.dataset?.toolId;
      if (typeof id !== "string" || !id) {
        throw new Error("TOOL_REGISTRY_CARD_ID_REQUIRED");
      }
      if (!tools.has(id)) {
        throw new Error("TOOL_REGISTRY_CARD_UNKNOWN");
      }
      if (card.dataset?.category !== tools.get(id).category) {
        throw new Error("TOOL_REGISTRY_CARD_CATEGORY_MISMATCH");
      }
      if (seen.has(id)) {
        throw new Error("TOOL_REGISTRY_CARD_DUPLICATE");
      }
      seen.set(id, card);
    }

    for (const tool of tools.values()) {
      if (!seen.has(tool.id)) {
        throw new Error("TOOL_REGISTRY_CARD_MISSING");
      }
    }

    if (seen.size !== tools.size) {
      throw new Error("TOOL_REGISTRY_CARD_COUNT_MISMATCH");
    }

    return Object.freeze({
      valid: true,
      toolCount: tools.size,
      serviceCount: services.size,
      categoryCount: listCategories().length
    });
  }

  registerCategory({ id: "text", label: "Text", heading: "Text Tools", icon: "📝", order: 10 });
  registerCategory({ id: "password", label: "Password", heading: "Password Tools", icon: "🔐", order: 20 });
  registerCategory({ id: "web", label: "Web / URL", heading: "Web & URL Tools", icon: "🌐", order: 30 });
  registerCategory({ id: "hash", label: "Hash", heading: "Hash Tools", icon: "🔐", order: 40 });
  registerCategory({ id: "validation", label: "Validation", heading: "Validation Tools", icon: "📧", order: 50 });

  const builtInTools = [
    { id: "text-analyzer", title: "Text Analyzer Pro", category: "text", mode: "inline", privacy: "local", serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["text", "analyzer", "analysis", "words", "characters", "symbols", "lines", "spaces"] },
    { id: "base64", title: "Base64 Encoder / Decoder Pro", category: "text", mode: "inline", privacy: "local", serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["base64", "encoder", "decoder", "encode", "decode", "text", "unicode"] },
    { id: "password-checker", title: "Password Quality Check", category: "password", mode: "inline", privacy: "local", serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["password", "checker", "quality", "length", "passphrase", "security"] },
    { id: "password-generator", title: "Password Generator Pro", category: "password", mode: "inline", privacy: "local", capabilities: ["crypto.random"], serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["password", "generator", "random", "symbols", "numbers", "uppercase", "lowercase"] },
    { id: "link-analyzer", title: "Link Analyzer Pro", category: "web", mode: "inline", privacy: "local", serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["link", "analyzer", "url", "domain", "status", "protocol", "hostname", "path", "query"] },
    { id: "url-parser", title: "URL Parser Pro", category: "web", mode: "inline", privacy: "local", serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["url", "parser", "analyze", "protocol", "hostname", "pathname", "query", "hash", "params"] },
    { id: "domain-extractor", title: "Domain Extractor Pro", category: "web", mode: "page", route: "domain-extractor.html", privacy: "external-request", capabilities: ["network.dns", "crypto.digest"], serviceDependencies: [{ id: "dns-intelligence", apiVersion: 1 }, { id: "clipboard", apiVersion: 1 }], keywords: ["domain", "extractor", "hostname", "protocol", "port", "path", "query", "fragment", "url", "dns", "dnssec"] },
    { id: "url-codec", title: "URL Encoder / Decoder Pro", category: "web", mode: "inline", privacy: "local", serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["url", "encoder", "decoder", "encode", "decode", "percent", "encoding", "decodeuricomponent", "encodeuricomponent", "query", "component"] },
    { id: "ip-analyzer", title: "IP Analyzer Pro", category: "web", mode: "inline", privacy: "local", serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["ip", "analyzer", "ipv4", "ipv6", "public", "private", "loopback", "network", "address"] },
    { id: "hash-generator", title: "Hash Generator Pro", category: "hash", mode: "inline", privacy: "local", capabilities: ["crypto.digest"], serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["hash", "generator", "sha", "sha-1", "sha-256", "digest", "text", "checksum"] },
    { id: "file-hash-checker", title: "File Hash Checker Pro", category: "hash", mode: "inline", privacy: "local", capabilities: ["file.read", "crypto.digest"], serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["file", "hash", "checker", "sha-256", "checksum", "integrity", "report"] },
    { id: "email-validator", title: "Email Format Checker", category: "validation", mode: "inline", privacy: "local", serviceDependencies: [{ id: "clipboard", apiVersion: 1 }], keywords: ["email", "format", "checker", "validate", "address", "mail", "syntax", "domain", "valid", "invalid"] }
  ];

  // Register shared services before tools so dependency references are
  // validated against an existing, immutable service catalogue.
  registerService({
    id: "dns-intelligence", title: "DNS Intelligence", privacy: "external-request",
    version: "1.0.0", apiVersion: 1,
    capabilities: ["network.dns", "crypto.digest"]
  });
  registerService({
    id: "clipboard", title: "Clipboard Service", privacy: "local",
    version: "1.0.0", apiVersion: 1,
    capabilities: ["clipboard.write"]
  });

  builtInTools.forEach(registerTool);

  window.AbudiToolRegistry = Object.freeze({
    version: VERSION,
    registerCategory,
    registerTool,
    registerService,
    get,
    has,
    listTools,
    listServices,
    listIds,
    listCategories,
    resolveServiceContracts,
    searchTools,
    validateDom
  });
})();
