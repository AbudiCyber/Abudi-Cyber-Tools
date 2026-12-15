// Abudi Cyber Tools - Host Startup Preflight v1.0
// Validates page metadata against host-owned grants before trusted app modules load.
// This is a startup admission check, not a JavaScript sandbox or runtime permission boundary.
(() => {
  "use strict";

  const VERSION = "1.0.0";
  const registry = window.AbudiToolRegistry;
  const hostGrants = window.AbudiToolHostGrantCatalogue;

  if (
    typeof registry?.get !== "function" ||
    typeof registry?.validateDom !== "function" ||
    typeof hostGrants?.evaluatePreflight !== "function"
  ) {
    throw new Error("TOOL_HOST_STARTUP_DEPENDENCIES_NOT_READY");
  }

  function fail(code, toolId = null, denialCode = null) {
    const error = new Error(code);
    Object.defineProperties(error, {
      code: { value: code, enumerable: true },
      toolId: { value: toolId, enumerable: true },
      denialCode: { value: denialCode, enumerable: true }
    });
    throw error;
  }

  function getPageToolIds(root) {
    const explicitToolId = root.body?.getAttribute("data-host-tool-id");

    if (explicitToolId !== null && explicitToolId !== undefined) {
      if (
        typeof explicitToolId !== "string" ||
        !/^[a-z][a-z0-9-]{1,63}$/.test(explicitToolId)
      ) {
        fail("TOOL_HOST_STARTUP_TARGET_INVALID");
      }
      if (root.querySelectorAll(".tool-card").length !== 0) {
        fail("TOOL_HOST_STARTUP_TARGET_AMBIGUOUS", explicitToolId);
      }
      return [explicitToolId];
    }

    const validation = registry.validateDom(root);
    if (validation?.valid !== true || !Number.isSafeInteger(validation.toolCount)) {
      fail("TOOL_HOST_STARTUP_DOM_INVALID");
    }

    const cards = Array.from(root.querySelectorAll(".tool-card"));
    const ids = cards.map(card => card.dataset?.toolId);

    if (
      ids.length === 0 ||
      ids.some(id => typeof id !== "string" || !/^[a-z][a-z0-9-]{1,63}$/.test(id)) ||
      new Set(ids).size !== ids.length
    ) {
      fail("TOOL_HOST_STARTUP_TARGETS_INVALID");
    }

    return ids;
  }

  const pageToolIds = getPageToolIds(document);
  const preflightResults = [];

  for (const toolId of pageToolIds) {
    const descriptor = registry.get(toolId);
    if (!descriptor || descriptor.kind !== "tool") {
      fail("TOOL_HOST_STARTUP_TOOL_UNKNOWN", toolId);
    }

    let decision;
    try {
      decision = hostGrants.evaluatePreflight(toolId);
    } catch {
      fail("TOOL_HOST_PREFLIGHT_EVALUATION_FAILED", toolId);
    }

    if (
      !decision ||
      decision.toolId !== toolId ||
      decision.decision !== "preflight-pass" ||
      decision.allowed !== true ||
      !Array.isArray(decision.requiredCapabilities) ||
      !Array.isArray(decision.hostApprovedCapabilities) ||
      decision.missingCapabilities?.length !== 0 ||
      decision.staleCapabilities?.length !== 0
    ) {
      fail(
        "TOOL_HOST_PREFLIGHT_DENIED",
        toolId,
        typeof decision?.code === "string" ? decision.code : "HOST_GRANT_DECISION_INVALID"
      );
    }

    preflightResults.push(Object.freeze({
      toolId,
      decision: "preflight-pass",
      requiredCapabilities: Object.freeze([...decision.requiredCapabilities]),
      hostApprovedCapabilities: Object.freeze([...decision.hostApprovedCapabilities])
    }));
  }

  window.AbudiToolHostStartup = Object.freeze({
    version: VERSION,
    status: "ready",
    mode: "metadata-preflight-only",
    pageToolIds: Object.freeze([...pageToolIds]),
    preflightResults: Object.freeze(preflightResults)
  });
})();
