// Abudi Cyber Tools - Shared Tool Contracts v1.0
// Stable cross-tool input, error, and result envelopes.
// This module deliberately preserves tool-specific error codes and user-facing copy.
(() => {
  "use strict";

  const VERSION = "1.0.0";
  const RESULT_VERSION = 1;
  const FALLBACK_TOOL_NAMES = Object.freeze([
    "text-analyzer", "password-checker", "password-generator", "link-analyzer",
    "hash-generator", "base64", "email-validator", "url-parser", "url-codec",
    "ip-analyzer", "file-hash-checker", "domain-extractor", "dns-intelligence", "clipboard"
  ]);

  function getToolNames() {
    const registry = window.AbudiToolRegistry;
    return registry && typeof registry.listIds === "function"
      ? new Set(registry.listIds())
      : new Set(FALLBACK_TOOL_NAMES);
  }

  function isKnownTool(tool) {
    return getToolNames().has(tool);
  }

  const ERROR_CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;
  const CATEGORIES = new Set([
    "validation",
    "unsupported",
    "unavailable",
    "transient",
    "cancelled",
    "contract",
    "operation"
  ]);
  const ERROR_SOURCES = new Set([
    "fallback",
    "normalized-abort",
    "typed",
    "legacy"
  ]);

  function assertToolName(tool) {
    if (typeof tool !== "string" || !isKnownTool(tool)) {
      throw new TypeError("TOOL_CONTRACT_TOOL_UNKNOWN");
    }
    return tool;
  }

  function assertErrorCode(code) {
    if (typeof code !== "string" || !ERROR_CODE_PATTERN.test(code)) {
      throw new TypeError("TOOL_CONTRACT_ERROR_CODE_INVALID");
    }
    return code;
  }

  function inferCategory(code) {
    if (
      code === "OPERATION_CANCELLED" ||
      code === "ABORT_ERR" ||
      code.includes("CANCELLED") ||
      code.includes("ABORTED")
    ) return "cancelled";

    if (
      code.startsWith("INPUT_") ||
      code.startsWith("TEXT_INPUT_") ||
      code.startsWith("INVALID_") ||
      code.startsWith("EMPTY_") ||
      code.startsWith("MISSING_") ||
      code.startsWith("DNS_SPECIAL_USE_") ||
      code.startsWith("DNS_REQUIRES_") ||
      code.startsWith("NON_CANONICAL_")
    ) return "validation";

    if (
      code.startsWith("UNSUPPORTED") ||
      code.endsWith("_UNSUPPORTED")
    ) return "unsupported";

    if (
      code.startsWith("OUTPUT_") ||
      code.startsWith("RESULT_") ||
      code.startsWith("CONTRACT_") ||
      code.startsWith("TOOL_CONTRACT_")
    ) return "contract";

    if (
      code.includes("TIMEOUT") ||
      code.includes("NETWORK") ||
      code.includes("FETCH") ||
      code.includes("RATE_LIMIT") ||
      code.includes("TEMPORARY")
    ) return "transient";

    if (
      code.includes("NOT_READY") ||
      code.includes("NOT_AVAILABLE") ||
      code.includes("UNAVAILABLE") ||
      code.startsWith("SECURE_RANDOM_") ||
      code.startsWith("CRYPTO_")
    ) return "unavailable";

    return "operation";
  }

  function readErrorProperty(error, property) {
    try {
      return error === null || error === undefined
        ? undefined
        : error[property];
    } catch {
      return undefined;
    }
  }

  function createError(code, options = {}) {
    assertErrorCode(code);
    const tool = options.tool === undefined ? null : assertToolName(options.tool);
    const category = options.category === undefined
      ? inferCategory(code)
      : options.category;

    if (!CATEGORIES.has(category)) {
      throw new TypeError("TOOL_CONTRACT_ERROR_CATEGORY_INVALID");
    }

    if (
      options.retryable !== undefined &&
      typeof options.retryable !== "boolean"
    ) {
      throw new TypeError("TOOL_CONTRACT_RETRYABILITY_INVALID");
    }

    const retryable = options.retryable === undefined
      ? category === "transient" || category === "unavailable"
      : options.retryable;

    const error = new Error(code);
    error.name = "AbudiToolError";
    Object.defineProperties(error, {
      code: { value: code, enumerable: true },
      tool: { value: tool, enumerable: true },
      category: { value: category, enumerable: true },
      retryable: { value: retryable, enumerable: true }
    });
    return error;
  }

  function normalizeError(error, options = {}) {
    const tool = options.tool === undefined ? "domain-extractor" : assertToolName(options.tool);
    const fallbackCode = assertErrorCode(
      options.fallbackCode === undefined
        ? "OPERATION_FAILED"
        : options.fallbackCode
    );
    let code = fallbackCode;
    let source = "fallback";

    const errorName = readErrorProperty(error, "name");
    const errorCode = readErrorProperty(error, "code");
    const errorMessage = readErrorProperty(error, "message");

    if (errorName === "AbortError") {
      code = "OPERATION_CANCELLED";
      source = "normalized-abort";
    } else if (
      typeof errorCode === "string" &&
      ERROR_CODE_PATTERN.test(errorCode)
    ) {
      code = errorCode;
      source = "typed";
    } else if (
      typeof errorMessage === "string" &&
      ERROR_CODE_PATTERN.test(errorMessage)
    ) {
      // Legacy modules encode stable error identifiers in Error.message.
      code = errorMessage;
      source = "legacy";
    }

    const errorCategory = readErrorProperty(error, "category");
    const explicitCategory = CATEGORIES.has(errorCategory)
      ? errorCategory
      : inferCategory(code);
    const errorRetryable = readErrorProperty(error, "retryable");
    const retryable = typeof errorRetryable === "boolean"
      ? errorRetryable
      : explicitCategory === "transient" || explicitCategory === "unavailable";

    return Object.freeze({
      tool,
      code,
      category: explicitCategory,
      retryable,
      source
    });
  }

  function validateString(value, options = {}) {
    const typeCode = assertErrorCode(options.typeCode || "INPUT_TYPE_INVALID");
    const requiredCode = assertErrorCode(options.requiredCode || "INPUT_REQUIRED");
    const lengthCode = assertErrorCode(options.lengthCode || "INPUT_TOO_LONG");

    if (typeof value !== "string") {
      throw createError(typeCode, { tool: options.tool });
    }

    const measuredValue = options.trimForValidation === true ? value.trim() : value;
    if (
      options.required === true &&
      (options.allowWhitespaceOnly === true
        ? measuredValue.length === 0
        : measuredValue.trim().length === 0)
    ) {
      throw createError(requiredCode, { tool: options.tool });
    }

    if (options.maxCodePoints !== undefined) {
      if (!Number.isSafeInteger(options.maxCodePoints) || options.maxCodePoints < 0) {
        throw new TypeError("TOOL_CONTRACT_MAX_LENGTH_INVALID");
      }
      if (Array.from(value).length > options.maxCodePoints) {
        throw createError(lengthCode, { tool: options.tool });
      }
    }

    return options.trim === true ? value.trim() : value;
  }

  function validateInteger(value, options = {}) {
    const typeCode = assertErrorCode(
      options.typeCode === undefined ? "INPUT_TYPE_INVALID" : options.typeCode
    );
    const rangeCode = assertErrorCode(
      options.rangeCode === undefined ? "INPUT_OUT_OF_RANGE" : options.rangeCode
    );
    const min = options.min;
    const max = options.max;

    if (
      (min !== undefined && !Number.isSafeInteger(min)) ||
      (max !== undefined && !Number.isSafeInteger(max)) ||
      (min !== undefined && max !== undefined && min > max)
    ) {
      throw new TypeError("TOOL_CONTRACT_INTEGER_RANGE_INVALID");
    }

    if (!Number.isSafeInteger(value)) {
      throw createError(typeCode, { tool: options.tool });
    }
    if (
      (min !== undefined && value < min) ||
      (max !== undefined && value > max)
    ) {
      throw createError(rangeCode, { tool: options.tool });
    }
    return value;
  }

  function validateOneOf(value, allowedValues, options = {}) {
    if (!Array.isArray(allowedValues) || allowedValues.length === 0) {
      throw new TypeError("TOOL_CONTRACT_ALLOWED_VALUES_INVALID");
    }
    if (!allowedValues.includes(value)) {
      throw createError(options.code || "INPUT_UNSUPPORTED", { tool: options.tool });
    }
    return value;
  }

  function validateOutput(value, predicate, options = {}) {
    if (typeof predicate !== "function" || !predicate(value)) {
      throw createError(options.code || "OUTPUT_CONTRACT_INVALID", {
        tool: options.tool,
        category: "contract"
      });
    }
    return value;
  }

  function success(tool, data) {
    assertToolName(tool);
    if (data === undefined) {
      throw createError("OUTPUT_CONTRACT_INVALID", {
        tool,
        category: "contract"
      });
    }
    return Object.freeze({
      version: RESULT_VERSION,
      tool,
      status: "success",
      data,
      error: null
    });
  }

  function failure(tool, error, fallbackCode = "OPERATION_FAILED") {
    assertToolName(tool);
    return Object.freeze({
      version: RESULT_VERSION,
      tool,
      status: "failure",
      data: null,
      error: normalizeError(error, { tool, fallbackCode })
    });
  }

  function isResult(value, expectedTool) {
    try {
      if (
        !value ||
        typeof value !== "object" ||
        value.version !== RESULT_VERSION ||
        typeof value.tool !== "string" ||
        !isKnownTool(value.tool) ||
        (expectedTool !== undefined && value.tool !== expectedTool) ||
        (value.status !== "success" && value.status !== "failure")
      ) return false;

      if (value.status === "success") {
        return value.error === null && value.data !== undefined;
      }

      const error = value.error;
      return value.data === null &&
        error !== null &&
        typeof error === "object" &&
        error.tool === value.tool &&
        typeof error.code === "string" &&
        ERROR_CODE_PATTERN.test(error.code) &&
        typeof error.category === "string" &&
        CATEGORIES.has(error.category) &&
        typeof error.retryable === "boolean" &&
        typeof error.source === "string" &&
        ERROR_SOURCES.has(error.source);
    } catch {
      // A result predicate must reject malformed or hostile values, not throw.
      return false;
    }
  }

  function assertResult(value, expectedTool) {
    if (!isResult(value, expectedTool)) {
      throw createError("RESULT_CONTRACT_INVALID", {
        tool: expectedTool,
        category: "contract"
      });
    }
    return value;
  }

  function capture(tool, operation, fallbackCode = "OPERATION_FAILED") {
    assertToolName(tool);
    if (typeof operation !== "function") {
      return failure(tool, createError("INPUT_TYPE_INVALID", { tool }), "INPUT_TYPE_INVALID");
    }
    try {
      const data = operation();
      const then = data && data.then;
      if (typeof then === "function") {
        // capture() is synchronous. Assimilate the thenable with both callbacks
        // so a later rejection is observed without violating the thenable API.
        try {
          new Promise((resolve, reject) => then.call(data, resolve, reject))
            .catch(() => {});
        } catch {
          // A malformed thenable is still an unsupported async result.
        }
        return failure(tool, createError("OUTPUT_ASYNC_OPERATION_NOT_SUPPORTED", {
          tool,
          category: "contract"
        }));
      }
      return success(tool, data === undefined ? null : data);
    } catch (error) {
      return failure(tool, error, fallbackCode);
    }
  }

  async function captureAsync(tool, operation, fallbackCode = "OPERATION_FAILED") {
    assertToolName(tool);
    if (typeof operation !== "function") {
      return failure(tool, createError("INPUT_TYPE_INVALID", { tool }), "INPUT_TYPE_INVALID");
    }
    try {
      const data = await operation();
      return success(tool, data === undefined ? null : data);
    } catch (error) {
      return failure(tool, error, fallbackCode);
    }
  }

  window.AbudiToolContracts = Object.freeze({
    version: VERSION,
    resultVersion: RESULT_VERSION,
    get tools() { return Object.freeze(Array.from(getToolNames())); },
    createError,
    normalizeError,
    validateString,
    validateInteger,
    validateOneOf,
    validateOutput,
    success,
    failure,
    isResult,
    assertResult,
    capture,
    captureAsync
  });
})();