// Abudi Cyber Tools - Capability Policy v1.0
// Declarative least-privilege checks for trusted, first-party modules.
// This is an in-process policy gate, NOT a sandbox for untrusted JavaScript.
(() => {
  "use strict";

  const VERSION = "1.0.0";
  const PRIVACY_MODES = Object.freeze(["local", "external-request", "remote-service"]);
  const CAPABILITIES = Object.freeze([
    "ai.local-inference",
    "ai.remote-inference",
    "clipboard.write",
    "crypto.digest",
    "crypto.random",
    "file.read",
    "file.write",
    "network.dns",
    "network.http"
  ]);
  const CAPABILITY_SET = new Set(CAPABILITIES);
  const EXTERNAL_CAPABILITIES = new Set([
    "ai.remote-inference",
    "network.dns",
    "network.http"
  ]);
  const REMOTE_SERVICE_CAPABILITIES = new Set([
    "ai.remote-inference",
    "network.http"
  ]);

  function assertRecord(value, code) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new TypeError(code);
    }
  }

  function normalizeCapabilities(value, code = "TOOL_CAPABILITY_LIST_INVALID") {
    if (!Array.isArray(value) || value.length > CAPABILITIES.length) {
      throw new TypeError(code);
    }
    const normalized = [];
    const seen = new Set();
    for (const capability of value) {
      if (typeof capability !== "string" || !CAPABILITY_SET.has(capability)) {
        throw new TypeError("TOOL_CAPABILITY_UNKNOWN");
      }
      if (seen.has(capability)) {
        throw new TypeError("TOOL_CAPABILITY_DUPLICATE");
      }
      seen.add(capability);
      normalized.push(capability);
    }
    return Object.freeze(normalized);
  }

  function validateDeclaration(privacy, requiredCapabilities = []) {
    if (!PRIVACY_MODES.includes(privacy)) {
      throw new TypeError("TOOL_CAPABILITY_PRIVACY_INVALID");
    }
    const required = normalizeCapabilities(requiredCapabilities);
    const usesExternalCapability = required.some(capability =>
      EXTERNAL_CAPABILITIES.has(capability)
    );

    if (privacy === "local" && usesExternalCapability) {
      throw new TypeError("TOOL_CAPABILITY_PRIVACY_CONFLICT");
    }
    if (privacy === "external-request" && !usesExternalCapability) {
      throw new TypeError("TOOL_CAPABILITY_EXTERNAL_DECLARATION_REQUIRED");
    }
    if (privacy === "remote-service" &&
        !required.some(capability => REMOTE_SERVICE_CAPABILITIES.has(capability))) {
      throw new TypeError("TOOL_CAPABILITY_REMOTE_SERVICE_DECLARATION_REQUIRED");
    }
    return required;
  }

  function authorize(manifest, grantedCapabilities = []) {
    assertRecord(manifest, "TOOL_CAPABILITY_MANIFEST_INVALID");
    const required = validateDeclaration(manifest.privacy, manifest.capabilities);
    const granted = normalizeCapabilities(grantedCapabilities, "TOOL_CAPABILITY_GRANTS_INVALID");
    const grantedSet = new Set(granted);
    const missing = required.filter(capability => !grantedSet.has(capability));
    return Object.freeze({
      allowed: missing.length === 0,
      status: missing.length === 0 ? "allowed" : "denied",
      code: missing.length === 0 ? null : "TOOL_CAPABILITY_NOT_GRANTED",
      tool: typeof manifest.id === "string" ? manifest.id : null,
      privacy: manifest.privacy,
      requiredCapabilities: required,
      grantedCapabilities: granted,
      missingCapabilities: Object.freeze(missing)
    });
  }

  function createCapabilityContext(manifest, grantedCapabilities, providers) {
    const decision = authorize(manifest, grantedCapabilities);
    if (!decision.allowed) throw new Error(decision.code);
    assertRecord(providers, "TOOL_CAPABILITY_PROVIDERS_INVALID");
    const exposed = Object.create(null);
    for (const capability of decision.requiredCapabilities) {
      const provider = Object.getOwnPropertyDescriptor(providers, capability);
      if (!provider || typeof provider.value !== "function") {
        throw new Error("TOOL_CAPABILITY_PROVIDER_NOT_READY");
      }
      Object.defineProperty(exposed, capability, {
        value: provider.value,
        enumerable: true,
        writable: false,
        configurable: false
      });
    }
    return Object.freeze({
      tool: decision.tool,
      privacy: decision.privacy,
      capabilities: Object.freeze(exposed),
      grantedCapabilities: decision.grantedCapabilities
    });
  }

  window.AbudiToolCapabilityPolicy = Object.freeze({
    version: VERSION,
    privacyModes: PRIVACY_MODES,
    capabilities: CAPABILITIES,
    normalizeCapabilities,
    validateDeclaration,
    authorize,
    createCapabilityContext
  });
})();