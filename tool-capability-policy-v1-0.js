// Abudi Cyber Tools - Capability Declaration Policy v1.1
// Validates declarations only. It does not grant runtime authority.
(() => {
  "use strict";

  const VERSION = "1.1.0";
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

  window.AbudiToolCapabilityPolicy = Object.freeze({
    version: VERSION,
    privacyModes: PRIVACY_MODES,
    capabilities: CAPABILITIES,
    normalizeCapabilities,
    validateDeclaration
  });
})();
