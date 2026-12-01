// Abudi Cyber Tools - Shared Tool Contracts v1.0
// Stable cross-tool input, error, and result envelopes.
// This module deliberately preserves tool-specific error codes and user-facing copy.
(() => {
  "use strict";

  const VERSION = "1.0.0";
  const RESULT_VERSION = 1;
  const TOOL_NAMES = new Set([
    "text-analyzer",
    "password-checker",
    "password-generator",
    "link-analyzer",
    "hash-generator",
    "base64",
    "email-validator",
    "url-parser",
    "url-codec",
    "ip-analyzer",
    "file-hash-checker",
    "domain-extractor",
    "dns-intelligence",
    "clipboard"
  ]);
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

  function assertToolName(tool) {
    if (typeof tool !== "string" || !TOOL_NAMES.has(tool)) {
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

  function createError(code, options = {}) {
    assertErrorCode(code);
    const tool = options.tool === undefined ? null : assertToolName(options.tool);
    const category = options.category === undefined
      ? inferCategory(code)
      : options.category;

    if (!CATEGORIES.has(category)) {
      throw new TypeError("TOOL_CONTRACT_ERROR_CATEGORY_INVALID");
    }

    const retryable = options.retryable === undefined
      ? category === "transient" || category === "unavailable"
      : options.retryable === true;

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
    const fallbackCode = assertErrorCode(options.fallbackCode || "OPERATION_FAILED");
    let code = fallbackCode;
    let source = "fallback";

    if (error && error.name === "AbortError") {
      code = "OPERATION_CANCELLED";
      source = "normalized-abort";
    } else if (
      error &&
      typeof error.code === "string" &&
      ERROR_CODE_PATTERN.test(error.code)
    ) {
      code = error.code;
      source = "typed";
    } else if (
      error &&
      typeof error.message === "string" &&
      ERROR_CODE_PATTERN.test(error.message)
    ) {
      // Legacy modules encode stable error identifiers in Error.message.
      code = error.message;
      source = "legacy";
    }

    const explicitCategory = error && CATEGORIES.has(error.category)
      ? error.category
      : inferCategory(code);
    const retryable = error && typeof error.retryable === "boolean"
      ? error.retryable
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
    if (!Number.isSafeInteger(value)) {
      throw createError(options.typeCode || "INPUT_TYPE_INVALID", { tool: options.tool });
    }
    if (
      (options.min !== undefined && value < options.min) ||
      (options.max !== undefined && value > options.max)
    ) {
      throw createError(options.rangeCode || "INPUT_OUT_OF_RANGE", { tool: options.tool });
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
    if (
      !value ||
      typeof value !== "object" ||
      value.version !== RESULT_VERSION ||
      !TOOL_NAMES.has(value.tool) ||
      !["success", "failure"].includes(value.status)
    ) return false;

    if (expectedTool !== undefined && value.tool !== expectedTool) return false;

    if (value.status === "success") {
      return value.error === null && value.data !== undefined;
    }

    return value.data === null &&
      value.error !== null &&
      typeof value.error === "object" &&
      value.error.tool === value.tool &&
      ERROR_CODE_PATTERN.test(value.error.code) &&
      CATEGORIES.has(value.error.category) &&
      typeof value.error.retryable === "boolean";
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
        // capture() is synchronous. Observe the async result's rejection before
        // returning the contract failure so callers do not create unhandled
        // rejections by accidentally passing an async operation.
        try {
          then.call(data, undefined, () => {});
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
    tools: Object.freeze(Array.from(TOOL_NAMES)),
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