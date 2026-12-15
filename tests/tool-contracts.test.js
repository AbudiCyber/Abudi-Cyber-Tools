const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");

const root = path.join(__dirname, "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const source = fs.readFileSync(path.join(root, "tool-contracts-v1-9.js"), "utf8");
const dom = new JSDOM(html, { runScripts: "outside-only", url: "https://example.test/" });

try {
  const { window } = dom;
  window.eval(source);
  const contracts = window.AbudiToolContracts;

  assert.ok(contracts, "The shared tool contract registry must be exposed.");
  assert.equal(contracts.version, "1.0.0");
  assert.equal(Object.isFrozen(contracts), true);
  assert.equal(Object.isFrozen(contracts.tools), true);

  // Stable, tool-scoped error contract.
  const typedError = contracts.createError("INPUT_REQUIRED", {
    tool: "email-validator"
  });
  assert.equal(typedError.name, "AbudiToolError");
  assert.equal(typedError.message, "INPUT_REQUIRED");
  assert.equal(typedError.code, "INPUT_REQUIRED");
  assert.equal(typedError.tool, "email-validator");
  assert.equal(typedError.category, "validation");
  assert.equal(typedError.retryable, false);
  assert.throws(
    () => contracts.createError("DNS_TIMEOUT", { retryable: "yes" }),
    error => error.message === "TOOL_CONTRACT_RETRYABILITY_INVALID"
  );

  const transientError = contracts.createError("DNS_TIMEOUT", {
    tool: "dns-intelligence"
  });
  assert.equal(transientError.category, "transient");
  assert.equal(transientError.retryable, true);

  const cancelled = contracts.normalizeError(
    new window.DOMException("Aborted", "AbortError"),
    { tool: "dns-intelligence" }
  );
  assert.equal(cancelled.code, "OPERATION_CANCELLED");
  assert.equal(cancelled.category, "cancelled");
  assert.equal(cancelled.retryable, false);

  const legacy = contracts.normalizeError(new Error("INVALID_BASE64_FORMAT"), {
    tool: "base64"
  });
  assert.equal(legacy.code, "INVALID_BASE64_FORMAT");
  assert.equal(legacy.source, "legacy");
  assert.equal(legacy.category, "validation");

  const unsupported = contracts.normalizeError(
    new Error("UNSUPPORTED_URL_SCHEME"),
    { tool: "url-parser" }
  );
  assert.equal(unsupported.code, "UNSUPPORTED_URL_SCHEME");
  assert.equal(unsupported.source, "legacy");
  assert.equal(unsupported.category, "unsupported");
  assert.equal(unsupported.retryable, false);

  const categoryCases = [
    { code: "INPUT_REQUIRED", category: "validation", retryable: false },
    { code: "UNSUPPORTED_URL_SCHEME", category: "unsupported", retryable: false },
    { code: "CRYPTO_UNAVAILABLE", category: "unavailable", retryable: true },
    { code: "DNS_TIMEOUT", category: "transient", retryable: true },
    { code: "OPERATION_CANCELLED", category: "cancelled", retryable: false },
    { code: "OUTPUT_CONTRACT_INVALID", category: "contract", retryable: false },
    { code: "TEXT_ANALYSIS_FAILED", category: "operation", retryable: false }
  ];
  for (const testCase of categoryCases) {
    const normalized = contracts.normalizeError(
      new Error(testCase.code),
      { tool: "text-analyzer" }
    );
    assert.equal(normalized.code, testCase.code);
    assert.equal(normalized.category, testCase.category, testCase.code);
    assert.equal(normalized.retryable, testCase.retryable, testCase.code);
  }

  const abortOverridesTransientCode = new Error("DNS_TIMEOUT");
  abortOverridesTransientCode.name = "AbortError";
  const normalizedAbort = contracts.normalizeError(abortOverridesTransientCode, {
    tool: "dns-intelligence"
  });
  assert.equal(normalizedAbort.code, "OPERATION_CANCELLED");
  assert.equal(normalizedAbort.category, "cancelled");
  assert.equal(normalizedAbort.retryable, false);

  assert.throws(
    () => contracts.createError("lowercase-code"),
    error => error.message === "TOOL_CONTRACT_ERROR_CODE_INVALID"
  );
  assert.throws(
    () => contracts.createError("INPUT_REQUIRED", { tool: "unknown-tool" }),
    error => error.message === "TOOL_CONTRACT_TOOL_UNKNOWN"
  );
  assert.throws(
    () => contracts.createError("INPUT_REQUIRED", { category: "mystery" }),
    error => error.message === "TOOL_CONTRACT_ERROR_CATEGORY_INVALID"
  );

  // Input contracts preserve raw data unless normalization is explicitly requested.
  const rawText = "  hello\n🌸  ";
  assert.equal(
    contracts.validateString(rawText, {
      tool: "text-analyzer",
      required: true,
      maxCodePoints: 20
    }),
    rawText
  );
  assert.equal(
    contracts.validateString("  alice@example.com  ", {
      tool: "email-validator",
      required: true,
      trim: true,
      maxCodePoints: 254
    }),
    "alice@example.com"
  );
  assert.throws(
    () => contracts.validateString(42, { tool: "text-analyzer" }),
    error => error.code === "INPUT_TYPE_INVALID"
  );
  assert.throws(
    () => contracts.validateString("   ", {
      tool: "text-analyzer",
      required: true
    }),
    error => error.code === "INPUT_REQUIRED"
  );
  assert.throws(
    () => contracts.validateString("🌸🌸🌸", {
      tool: "text-analyzer",
      maxCodePoints: 2
    }),
    error => error.code === "INPUT_TOO_LONG"
  );
  assert.equal(
    contracts.validateString("  ", {
      tool: "text-analyzer",
      required: true,
      allowWhitespaceOnly: true
    }),
    "  "
  );
  assert.equal(
    contracts.validateInteger(12, { min: 8, max: 64, tool: "password-generator" }),
    12
  );
  assert.throws(
    () => contracts.validateInteger(65, {
      min: 8,
      max: 64,
      tool: "password-generator"
    }),
    error => error.code === "INPUT_OUT_OF_RANGE"
  );
  assert.throws(
    () => contracts.validateInteger(12, { min: NaN }),
    error => error.message === "TOOL_CONTRACT_INTEGER_RANGE_INVALID"
  );
  assert.throws(
    () => contracts.validateInteger(12, { max: 8, min: 9 }),
    error => error.message === "TOOL_CONTRACT_INTEGER_RANGE_INVALID"
  );
  assert.throws(
    () => contracts.validateInteger(12, { max: 8.5 }),
    error => error.message === "TOOL_CONTRACT_INTEGER_RANGE_INVALID"
  );
  assert.throws(
    () => contracts.validateInteger(12, { typeCode: "bad" }),
    error => error.message === "TOOL_CONTRACT_ERROR_CODE_INVALID"
  );
  assert.throws(
    () => contracts.validateInteger(Number.MAX_SAFE_INTEGER + 1),
    error => error.code === "INPUT_TYPE_INVALID"
  );
  assert.equal(
    contracts.validateOneOf("SHA-256", ["SHA-1", "SHA-256"], {
      tool: "hash-generator"
    }),
    "SHA-256"
  );
  assert.throws(
    () => contracts.validateOneOf("MD5", ["SHA-1", "SHA-256"], {
      tool: "hash-generator"
    }),
    error => error.code === "INPUT_UNSUPPORTED"
  );
  assert.throws(
    () => contracts.validateOneOf("SHA-256", [], { tool: "hash-generator" }),
    error => error.message === "TOOL_CONTRACT_ALLOWED_VALUES_INVALID"
  );

  const validOutput = { characters: 3 };
  assert.equal(
    contracts.validateOutput(validOutput, value => value.characters === 3, {
      tool: "text-analyzer"
    }),
    validOutput
  );
  assert.throws(
    () => contracts.validateOutput({ characters: "three" }, value =>
      Number.isSafeInteger(value.characters), { tool: "text-analyzer" }),
    error => error.code === "OUTPUT_CONTRACT_INVALID" &&
      error.category === "contract"
  );
  assert.throws(
    () => contracts.validateOutput({}, null, { tool: "text-analyzer" }),
    error => error.code === "OUTPUT_CONTRACT_INVALID"
  );

  // Result envelopes are uniform and self-validating.
  const success = contracts.success("base64", { encoded: "aGVsbG8=" });
  assert.equal(JSON.stringify(success), JSON.stringify({
    version: 1,
    tool: "base64",
    status: "success",
    data: { encoded: "aGVsbG8=" },
    error: null
  }));
  assert.equal(Object.isFrozen(success), true);
  assert.equal(contracts.isResult(success, "base64"), true);
  assert.equal(contracts.isResult(success, "email-validator"), false);
  assert.equal(contracts.isResult({ ...success, tool: "unknown-tool" }), false);

  const malformedSymbolCode = {
    version: 1,
    tool: "base64",
    status: "failure",
    data: null,
    error: {
      tool: "base64",
      code: Symbol("INVALID_CODE"),
      category: "validation",
      retryable: false,
      source: "typed"
    }
  };
  assert.equal(contracts.isResult(malformedSymbolCode), false);

  const malformedSource = {
    version: 1,
    tool: "base64",
    status: "failure",
    data: null,
    error: {
      tool: "base64",
      code: "INVALID_BASE64_FORMAT",
      category: "validation",
      retryable: false,
      source: "unknown"
    }
  };
  assert.equal(contracts.isResult(malformedSource), false);

  const throwingGetterResult = {
    version: 1,
    tool: "base64",
    status: "failure",
    data: null,
    error: {
      tool: "base64",
      category: "validation",
      retryable: false,
      source: "typed"
    }
  };
  Object.defineProperty(throwingGetterResult.error, "code", {
    get() { throw new Error("UNTRUSTED_RESULT_GETTER"); }
  });
  assert.equal(contracts.isResult(throwingGetterResult), false);

  const failure = contracts.failure(
    "base64",
    new Error("INVALID_BASE64_FORMAT"),
    "BASE64_OPERATION_FAILED"
  );
  assert.equal(failure.status, "failure");
  assert.equal(failure.data, null);
  assert.equal(failure.error.code, "INVALID_BASE64_FORMAT");
  assert.equal(failure.error.tool, "base64");
  assert.equal(failure.error.source, "legacy");
  assert.equal(contracts.isResult(failure, "base64"), true);
  assert.equal(
    contracts.isResult({ ...failure, data: "stale-data" }, "base64"),
    false,
    "Failure envelopes must never retain stale success data."
  );
  assert.throws(
    () => contracts.assertResult({ status: "success" }, "base64"),
    error => error.message === "RESULT_CONTRACT_INVALID"
  );

  const captured = contracts.capture("text-analyzer", () => ({ words: 2 }));
  assert.equal(captured.status, "success");
  assert.deepEqual(captured.data, { words: 2 });

  const capturedFailure = contracts.capture("url-parser", () => {
    throw new Error("UNSUPPORTED_URL_SCHEME");
  });
  assert.equal(capturedFailure.status, "failure");
  assert.equal(capturedFailure.error.code, "UNSUPPORTED_URL_SCHEME");

  const asyncMisuse = contracts.capture("dns-intelligence", () => Promise.resolve("bad"));
  assert.equal(asyncMisuse.status, "failure");
  assert.equal(asyncMisuse.error.code, "OUTPUT_ASYNC_OPERATION_NOT_SUPPORTED");

  const throwingError = {};
  for (const property of ["name", "code", "message", "category", "retryable"]) {
    Object.defineProperty(throwingError, property, {
      get() { throw new Error("HOSTILE_ERROR_GETTER"); }
    });
  }
  const hostileFailure = contracts.capture("text-analyzer", () => {
    throw throwingError;
  }, "TEXT_ANALYSIS_FAILED");
  assert.equal(hostileFailure.status, "failure");
  assert.equal(hostileFailure.error.code, "TEXT_ANALYSIS_FAILED");
  assert.equal(hostileFailure.error.source, "fallback");

  console.log("Shared tool contracts regression test: PASS");
} finally {
  dom.window.close();
}

async function verifyAsyncCapture() {
  const asyncDom = new JSDOM("", { runScripts: "outside-only" });
  try {
    asyncDom.window.eval(source);
    const contracts = asyncDom.window.AbudiToolContracts;
    const success = await contracts.captureAsync("file-hash-checker", async () => "sha256");
    assert.equal(success.status, "success");
    assert.equal(success.data, "sha256");

    const failure = await contracts.captureAsync("file-hash-checker", async () => {
      throw new Error("CRYPTO_UNAVAILABLE");
    });
    assert.equal(failure.status, "failure");
    assert.equal(failure.error.code, "CRYPTO_UNAVAILABLE");

    // A synchronous capture must consume a later rejection from an accidental
    // async operation while still reporting OUTPUT_ASYNC_OPERATION_NOT_SUPPORTED.
    const unhandledRejections = [];
    const onUnhandledRejection = reason => unhandledRejections.push(reason);
    process.on("unhandledRejection", onUnhandledRejection);
    try {
      let rejectPending;
      const pending = new Promise((resolve, reject) => {
        rejectPending = reject;
      });
      const capturedAsyncFailure = contracts.capture(
        "dns-intelligence",
        () => pending
      );
      assert.equal(capturedAsyncFailure.status, "failure");
      assert.equal(
        capturedAsyncFailure.error.code,
        "OUTPUT_ASYNC_OPERATION_NOT_SUPPORTED"
      );

      rejectPending(new Error("DNS_ASYNC_REJECTION"));
      await new Promise(resolve => setImmediate(resolve));

      let thenableCallbacksValid = false;
      const rejectedThenable = {
        then(resolve, reject) {
          thenableCallbacksValid =
            typeof resolve === "function" && typeof reject === "function";
          setImmediate(() => reject(new Error("THENABLE_ASYNC_REJECTION")));
        }
      };
      const capturedThenableFailure = contracts.capture(
        "dns-intelligence",
        () => rejectedThenable
      );
      assert.equal(capturedThenableFailure.status, "failure");
      assert.equal(
        capturedThenableFailure.error.code,
        "OUTPUT_ASYNC_OPERATION_NOT_SUPPORTED"
      );
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(
        thenableCallbacksValid,
        true,
        "Thenable assimilation must provide both standard callbacks."
      );

      assert.deepEqual(
        unhandledRejections,
        [],
        "Synchronous capture must observe rejected promises and thenables."
      );
    } finally {
      process.removeListener("unhandledRejection", onUnhandledRejection);
    }
  } finally {
    asyncDom.window.close();
  }
}

verifyAsyncCapture().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
