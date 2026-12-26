const assert = require("node:assert/strict");
const path = require("node:path");
const { JSDOM, VirtualConsole } = require("jsdom");
const { TextEncoder, TextDecoder } = require("node:util");

const pagePath = path.join(__dirname, "..", "domain-extractor.html");
const virtualConsole = new VirtualConsole();
const expectedResourceErrors = [];
const unexpectedJsdomErrors = [];
virtualConsole.on("jsdomError", error => {
  if (error.message.includes("missing-test-module.js")) {
    expectedResourceErrors.push(error);
  } else {
    unexpectedJsdomErrors.push(error);
  }
});

function waitFor(condition, timeout = 5000) {
  const started = Date.now();

  return new Promise((resolve, reject) => {
    const check = () => {
      if (condition()) {
        resolve();
        return;
      }

      if (Date.now() - started >= timeout) {
        reject(new Error("Timed out waiting for Domain Extractor bootstrap."));
        return;
      }

      setTimeout(check, 25);
    };

    check();
  });
}

(async () => {
  const dom = await JSDOM.fromFile(pagePath, {
    runScripts: "dangerously",
    resources: "usable",
    virtualConsole,
    beforeParse(window) {
      window.TextEncoder = TextEncoder;
      window.TextDecoder = TextDecoder;
      Object.defineProperty(window.navigator, "clipboard", {
        configurable: true,
        value: {
          writeText: async () => true
        }
      });
      window.__fallbackCopyCalls = 0;
      window.__shouldThrowOnFallbackCopy = false;
      window.__fallbackCopyShouldReturnFalse = false;

      window.document.execCommand = command => {
        assert.equal(command, "copy");
        window.__fallbackCopyCalls += 1;

        if (window.__shouldThrowOnFallbackCopy) {
          throw new Error("FALLBACK_COPY_FAILED");
        }

        return !window.__fallbackCopyShouldReturnFalse;
      };
    }
  });

  try {
    const { window } = dom;

    let clipboardWrites = 0;
    let shouldRejectClipboard = false;
    const clipboardPayloads = [];

    window.navigator.clipboard.writeText = async text => {
      clipboardWrites += 1;
      clipboardPayloads.push(text);

      if (shouldRejectClipboard) {
        throw new Error("CLIPBOARD_DENIED");
      }
    };

    await waitFor(
      () =>
        typeof window.AbudiDomainActions?.bindAllActions === "function" &&
        typeof window.AbudiDomainRuntime?.validate === "function"
    );

    assert.ok(window.AbudiDomainBootstrap);
    assert.equal(window.AbudiDomainBootstrap.version, "1.10.7");
    assert.equal(
      window.document.querySelector('script[src^="domain-extractor-bootstrap-v1-9.js"]').getAttribute("src"),
      "domain-extractor-bootstrap-v1-9.js?v=1-9-49",
      "The bootstrap entry point must carry the current cache version."
    );
    assert.equal(
      Array.from(window.document.querySelectorAll("script[src]"))
        .filter(script => /(?:^|\/)(?:domain-|dnssec-|public-suffix-list-)[^/?]+\.js(?:\?|$)/.test(script.src))
        .every(script => new URL(script.src).searchParams.get("v") === "1-9-49"),
      true,
      "Every dynamically loaded module must use the same cache version."
    );
    const loadedModuleScripts = Array.from(
      window.document.querySelectorAll("script[src]")
    ).map(script => script.src);
    const publicSuffixListModuleIndex = loadedModuleScripts.findIndex(src =>
      src.includes("public-suffix-list-v1-9.js")
    );
    assert.ok(publicSuffixListModuleIndex >= 0, "Public suffix list module must be loaded.");
    assert.equal(
      new URL(loadedModuleScripts[publicSuffixListModuleIndex]).searchParams.get("v"),
      "1-9-49",
      "The dynamically loaded public suffix list must use the current cache version."
    );
    const nsecCoverageModuleIndex = loadedModuleScripts.findIndex(src =>
      src.includes("domain-dnssec-nsec-coverage-v1-9.js")
    );
    const dsDnskeyMatchingModuleIndex = loadedModuleScripts.findIndex(src =>
      src.includes("domain-dnssec-ds-dnskey-matching-v1-9.js")
    );
    const dnsIntelligenceModuleIndex = loadedModuleScripts.findIndex(src =>
      src.includes("domain-dns-intelligence-v1-9.js")
    );
    const rrsetCanonicalizationModuleIndex = loadedModuleScripts.findIndex(src =>
      src.includes("dnssec-rrset-canonicalization-v1-0.js")
    );
    assert.ok(nsecCoverageModuleIndex >= 0, "NSEC coverage module must be loaded.");
    assert.ok(rrsetCanonicalizationModuleIndex >= 0, "DNSSEC RRset canonicalization module must be loaded.");
    assert.ok(dnsIntelligenceModuleIndex < rrsetCanonicalizationModuleIndex);
    assert.equal(typeof window.AbudiDNSSECRrsetCanonicalization?.canonicalizeARecordSetFromParsedResponse, "function");
    assert.ok(dnsIntelligenceModuleIndex >= 0, "DNS intelligence module must be loaded.");
    assert.ok(
      nsecCoverageModuleIndex < dnsIntelligenceModuleIndex,
      "NSEC coverage dependency must load before DNS Intelligence consumes it."
    );
    const nsec3HashRangeModuleIndex = loadedModuleScripts.findIndex(src =>
      src.includes("domain-dnssec-nsec3-hash-range-v1-9.js")
    );
    assert.ok(nsec3HashRangeModuleIndex >= 0, "NSEC3 hash-range module must be loaded.");
    const nsec3ParamConsistencyModuleIndex = loadedModuleScripts.findIndex(src =>
      src.includes("domain-dnssec-nsec3-param-consistency-v1-9.js")
    );
    assert.ok(nsec3ParamConsistencyModuleIndex >= 0, "NSEC3 parameter-consistency module must be loaded.");
    assert.ok(dsDnskeyMatchingModuleIndex >= 0, "DS/DNSKEY matching module must be loaded.");
    assert.ok(dsDnskeyMatchingModuleIndex < dnsIntelligenceModuleIndex);
    assert.equal(typeof window.AbudiDNSSECDsDnskeyMatching?.evaluate, "function");
    assert.equal(
      typeof window.AbudiDNSSECNsec3HashRange.deriveNextCloserName,
      "function",
      "NSEC3 next-closer derivation must be available at runtime."
    );
    assert.equal(
      typeof window.AbudiDNSSECNsec3HashRange.evaluateClosestEncloserProof,
      "function",
      "NSEC3 closest-encloser evaluation must be available at runtime."
    );
    assert.equal(
      typeof window.AbudiDNSSECNsec3HashRange.evaluateNsec3NameErrorProof,
      "function",
      "NSEC3 name-error proof evaluation must be available at runtime."
    );
    assert.ok(
      nsec3HashRangeModuleIndex < dnsIntelligenceModuleIndex,
      "NSEC3 hash-range dependency must load before DNS Intelligence consumes it."
    );
    assert.ok(nsec3ParamConsistencyModuleIndex < dnsIntelligenceModuleIndex);
    assert.equal(typeof window.AbudiDNSSECNsecCoverage.evaluateNsecNoDataProof, "function");
    assert.equal(typeof window.AbudiDNSSECNsec3HashRange.evaluateNsec3NoDataProof, "function");
    assert.equal(typeof window.AbudiDNSSECNsec3ParamConsistency?.evaluate, "function");
    assert.equal(Object.isFrozen(window.AbudiDomainBootstrap), true);
    assert.equal(typeof window.AbudiDomainBootstrap.start, "function");
    assert.equal(typeof window.AbudiDomainBootstrap.load, "function");
    assert.equal(
      window.AbudiDomainErrors.getStartupErrorMessage(
        new Error("MODULE_LOAD_FAILED")
      ),
      "A required module failed to load: UNKNOWN_STARTUP_ERROR"
    );

    const clipboardWritesBeforeInvalidInputs = clipboardWrites;
    const fallbackCallsBeforeInvalidInputs = window.__fallbackCopyCalls;

    for (const invalidClipboardInput of [null, "", "   ", 123]) {
      await assert.rejects(
        window.AbudiDomainClipboardService.copy(invalidClipboardInput),
        error => error && error.message === "CLIPBOARD_TEXT_INVALID"
      );
    }

    assert.equal(
      clipboardWrites,
      clipboardWritesBeforeInvalidInputs,
      "Invalid clipboard input must not call the Clipboard API."
    );
    assert.equal(
      window.__fallbackCopyCalls,
      fallbackCallsBeforeInvalidInputs,
      "Invalid clipboard input must not invoke the fallback copy command."
    );

    const startupErrorCases = [
      {
        error: new window.Error("DOM_NOT_READY"),
        message: "Required page elements are unavailable."
      },
      {
        error: new window.Error("DOMAIN_RUNTIME_NOT_READY"),
        message: "The runtime validation module is unavailable."
      },
      {
        error: new window.Error("SOME_UNMAPPED_ERROR"),
        message: "A required module failed to load: SOME_UNMAPPED_ERROR"
      },
      {
        error: null,
        message: "A required module failed to load: UNKNOWN_STARTUP_ERROR"
      },
      {
        error: { message: "DOM_NOT_READY" },
        message: "A required module failed to load: UNKNOWN_STARTUP_ERROR"
      }
    ];

    for (const testCase of startupErrorCases) {
      assert.equal(
        window.AbudiDomainErrors.getStartupErrorMessage(testCase.error),
        testCase.message
      );
    }

    assert.equal(
      window.AbudiDomainBootstrap
        ? "present"
        : "missing",
      "present"
    );

    const bootstrapModuleLoader = window.AbudiDomainBootstrap.load.bind(
      window.AbudiDomainBootstrap
    );

    await assert.rejects(
      bootstrapModuleLoader("missing-test-module.js"),
      error =>
        error &&
        error.message === "MODULE_LOAD_FAILED" &&
        error.moduleFile === "missing-test-module.js"
    );
    assert.equal(
      expectedResourceErrors.length,
      1,
      "The negative module-load test must emit exactly one expected jsdom resource error."
    );
    assert.equal(
      unexpectedJsdomErrors.length,
      0,
      "Unexpected jsdom resource or runtime errors must fail the smoke test."
    );

    window.AbudiDomainRuntime.validate();

    const runtimeDependencyCases = [
      ["AbudiDomainExtension", "DOMAIN_EXTENSION_NOT_READY"],
      ["AbudiDomainSecurity", "DOMAIN_SECURITY_EXTENSION_NOT_READY"],
      ["AbudiPublicSuffixList", "PUBLIC_SUFFIX_LIST_NOT_READY"],
      ["AbudiPublicSuffixService", "PUBLIC_SUFFIX_SERVICE_NOT_READY"],
      ["AbudiDomainTLD", "DOMAIN_TLD_EXTENSION_NOT_READY"],
      ["AbudiDomainSubdomain", "DOMAIN_SUBDOMAIN_EXTENSION_NOT_READY"],
      ["AbudiDNSIntelligence", "DOMAIN_DNS_INTELLIGENCE_NOT_READY"],
      ["AbudiDNSSECNsecCoverage", "DNSSEC_NSEC_COVERAGE_NOT_READY"],
      ["AbudiDNSSECNsec3HashRange", "DNSSEC_NSEC3_HASH_RANGE_NOT_READY"],
      ["AbudiDNSSECNsec3ParamConsistency", "DNSSEC_NSEC3_PARAM_CONSISTENCY_NOT_READY"],
      ["AbudiDNSSECDsDnskeyMatching", "DNSSEC_DS_DNSKEY_MATCHING_NOT_READY"],
      ["AbudiDNSSECRrsetCanonicalization", "DNSSEC_RRSET_CANONICALIZATION_NOT_READY"]
    ];

    for (const [globalName, expectedError] of runtimeDependencyCases) {
      const originalModule = window[globalName];
      window[globalName] = Object.freeze({});
      assert.throws(
        () => window.AbudiDomainRuntime.validate(),
        error => error && error.message === expectedError,
        globalName + " must be required by the runtime module contract."
      );
      window[globalName] = originalModule;
      assert.doesNotThrow(
        () => window.AbudiDomainRuntime.validate(),
        globalName + " must pass runtime validation after restoration."
      );
    }

    const parsedRrsetFixture = window.AbudiDNSIntelligence.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [
        { name: "cloudflare.com.", type: 1, TTL: 120, data: "192.0.2.44" },
        { name: "cloudflare.com.", type: 1, TTL: 120, data: "192.0.2.3" },
        { name: "cloudflare.com.", type: 46, TTL: 120,
          data: "A 13 2 3600 20300101000000 20260101000000 12345 cloudflare.com. QUJD" },
        { name: "cloudflare.com.", type: 46, TTL: 90,
          data: "A 13 2 3600 20300101000000 20260101000000 12346 cloudflare.com. REVG" }
      ]
    }, "A", "cloudflare.com");
    const integratedRrset = window.AbudiDNSSECRrsetCanonicalization
      .canonicalizeARecordSetFromParsedResponse(parsedRrsetFixture, "cloudflare.com");
    assert.equal(integratedRrset.resolverTTL, 120);
    assert.equal(integratedRrset.originalTTL, 3600);
    assert.equal(integratedRrset.coveringRrsigCount, 2);
    assert.deepEqual(Array.from(integratedRrset.coveringRrsigTTLs), [120, 90]);
    assert.equal(integratedRrset.canonicalRecords.length, 2);
    assert.equal(integratedRrset.cryptographicallyValidated, false);

    // Exercise wildcard expansion through the real DNS parser boundary,
    // not only with a hand-built canonicalizer input.
    const parsedWildcardRrsetFixture = window.AbudiDNSIntelligence.parseResponse({
      Status: 0,
      Question: [{ name: "host.example.com.", type: 1 }],
      Answer: [
        { name: "host.example.com.", type: 1, TTL: 60, data: "192.0.2.10" },
        { name: "host.example.com.", type: 46, TTL: 60,
          data: "A 13 2 300 20300101000000 20260101000000 12345 example.com. QUJD" }
      ]
    }, "A", "host.example.com");
    const integratedWildcardRrset = window.AbudiDNSSECRrsetCanonicalization
      .canonicalizeARecordSetFromParsedResponse(
        parsedWildcardRrsetFixture,
        "host.example.com"
      );
    assert.equal(integratedWildcardRrset.responseOwnerName, "host.example.com.");
    assert.equal(integratedWildcardRrset.ownerName, "*.example.com.");
    assert.equal(integratedWildcardRrset.originalTTL, 300);
    assert.equal(integratedWildcardRrset.coveringRrsigCount, 1);
    assert.equal(integratedWildcardRrset.canonicalRecords.length, 1);
    assert.equal(integratedWildcardRrset.cryptographicallyValidated, false);

    const originalNsecCoverage = window.AbudiDNSSECNsecCoverage;
    window.AbudiDNSSECNsecCoverage = Object.freeze({ ...originalNsecCoverage, evaluateNsecNoDataProof: undefined });
    assert.throws(() => window.AbudiDomainRuntime.validate(), error => error?.message === "DNSSEC_NSEC_COVERAGE_NOT_READY");
    window.AbudiDNSSECNsecCoverage = originalNsecCoverage;
    assert.doesNotThrow(() => window.AbudiDomainRuntime.validate());

    const originalNsec3HashRange = window.AbudiDNSSECNsec3HashRange;
    window.AbudiDNSSECNsec3HashRange = Object.freeze({ ...originalNsec3HashRange, evaluateNsec3NoDataProof: undefined });
    assert.throws(() => window.AbudiDomainRuntime.validate(), error => error?.message === "DNSSEC_NSEC3_HASH_RANGE_NOT_READY");
    window.AbudiDNSSECNsec3HashRange = originalNsec3HashRange;
    assert.doesNotThrow(() => window.AbudiDomainRuntime.validate());

    const originalParamConsistency = window.AbudiDNSSECNsec3ParamConsistency;
    window.AbudiDNSSECNsec3ParamConsistency = Object.freeze({ ...originalParamConsistency, evaluate: undefined });
    assert.throws(() => window.AbudiDomainRuntime.validate(), error => error?.message === "DNSSEC_NSEC3_PARAM_CONSISTENCY_NOT_READY");
    window.AbudiDNSSECNsec3ParamConsistency = originalParamConsistency;
    assert.doesNotThrow(() => window.AbudiDomainRuntime.validate());

    const originalPSL = window.AbudiPublicSuffixList;
    window.AbudiPublicSuffixList = Object.freeze({
      version: originalPSL.version,
      rules: Object.freeze([])
    });
    assert.throws(
      () => window.AbudiDomainRuntime.validate(),
      error => error && error.message === "PUBLIC_SUFFIX_LIST_NOT_READY",
      "A present but empty Public Suffix List must fail the data contract."
    );
    window.AbudiPublicSuffixList = originalPSL;
    assert.doesNotThrow(
      () => window.AbudiDomainRuntime.validate(),
      "A restored Public Suffix List must satisfy the runtime data contract."
    );

    window.AbudiDomainActions.bindAllActions();

    const { input, result, analyzeButton, copyButton, clearButton } =
      window.AbudiDomainDOM.getElements();

    assert.ok(input);
    assert.ok(result);
    assert.ok(analyzeButton);
    assert.ok(copyButton);
    assert.ok(clearButton);

    assert.equal(Object.isFrozen(window.AbudiDomainDOM.getElements()), true);
    assert.doesNotThrow(() => window.AbudiDomainDOM.validateElements());

    const originalClearButton = clearButton;
    clearButton.remove();

    assert.throws(
      () => window.AbudiDomainDOM.validateElements(),
      error => error && error.message === "DOM_NOT_READY"
    );

    assert.equal(window.AbudiDomainDOM.getElements().clearButton, null);
    originalClearButton.remove();

    window.document.body.appendChild(originalClearButton);
    assert.doesNotThrow(() => window.AbudiDomainDOM.validateElements());

    const missingResultElement = window.document.createElement("div");

    assert.throws(
      () => window.AbudiDomainResultService.getText(null),
      error => error && error.message === "DOMAIN_RESULT_ELEMENT_NOT_READY"
    );
    assert.throws(
      () => window.AbudiDomainResultService.setText(null, "ignored"),
      error => error && error.message === "DOMAIN_RESULT_ELEMENT_NOT_READY"
    );

    window.AbudiDomainResultService.setText(missingResultElement, "safe text");
    assert.equal(window.AbudiDomainResultService.getText(missingResultElement), "safe text");

    window.AbudiDomainResultService.setText(missingResultElement, "");
    assert.equal(missingResultElement.textContent, "");
    assert.equal(window.AbudiDomainResultService.getText(missingResultElement), "");

    window.AbudiDomainResultService.setText(missingResultElement, 42);
    assert.equal(missingResultElement.textContent, "");

    window.AbudiDomainResultService.setText(missingResultElement, "<img src=x onerror=alert(1)>");
    assert.equal(
      missingResultElement.querySelector("img"),
      null,
      "Result service must write text rather than parse HTML."
    );
    assert.equal(
      window.AbudiDomainResultService.getText(missingResultElement),
      "<img src=x onerror=alert(1)>"
    );
    assert.equal(Object.isFrozen(window.AbudiDomainResultService), true);

    missingResultElement.textContent = "  padded result  ";
    assert.equal(
      window.AbudiDomainResultService.getText(missingResultElement),
      "padded result"
    );

    const validHttp = window.AbudiDomainValidationService.validateInput("http://example.com:8080/a?b=2#c");
    assert.equal(validHttp.valid, true);
    assert.equal(validHttp.value, "http://example.com:8080/a?b=2#c");
    assert.equal(validHttp.message, "");
    assert.equal(Object.isFrozen(validHttp), true);

    const validBare = window.AbudiDomainValidationService.validateInput("Example.COM");
    assert.equal(validBare.valid, true);
    assert.equal(validBare.value, "Example.COM");
    assert.equal(validBare.message, "");
    assert.equal(Object.isFrozen(validBare), true);

    const nonStringInputs = [null, undefined, 42, {}, []];

    for (const value of nonStringInputs) {
      const validation = window.AbudiDomainValidationService.validateInput(value);

      assert.equal(validation.valid, false);
      assert.equal(validation.value, "");
      assert.equal(
        validation.message,
        "Please enter a valid domain or URL.\nExample: example.com"
      );
      assert.equal(Object.isFrozen(validation), true);
    }

    const invalidResult = window.AbudiDomainValidationService.createInvalidResult("bad input");
    assert.equal(invalidResult.valid, false);
    assert.equal(invalidResult.value, "bad input");
    assert.equal(Object.isFrozen(invalidResult), true);

    const unsupportedProtocols = [
      "ftp://example.com",
      "file://example.com",
      "javascript://example.com"
    ];

    for (const value of unsupportedProtocols) {
      const validation =
        window.AbudiDomainValidationService.validateInput(value);

      assert.equal(validation.valid, false);
    }

    const malformedInputs = [
      "https://",
      "https://?",
      "https://#fragment",
      "http://[invalid",
      "https://example.com\\@evil.com"
    ];

    for (const value of malformedInputs) {
      const validation =
        window.AbudiDomainValidationService.validateInput(value);

      assert.equal(validation.valid, false);
    }

    const directInputTypeCases = [null, undefined, 42, {}, []];
    const directParserCases = [
      ["extractor", value => window.AbudiDomainExtractor.extractDomain(value)],
      ["origin", value => window.AbudiDomainExtension.getOrigin(value)],
      ["security", value => window.AbudiDomainSecurity.isSecure(value)],
      ["TLD", value => window.AbudiDomainTLD.getTLD(value)],
      ["subdomain", value => window.AbudiDomainSubdomain.getSubdomain(value)]
    ];

    for (const value of directInputTypeCases) {
      for (const [label, parse] of directParserCases) {
        assert.throws(
          () => parse(value),
          error => error && error.message === "INVALID_INPUT_TYPE",
          label + " parser must reject non-string input."
        );
      }
    }

    const extracted = window.AbudiDomainExtractor.extractDomain(
      "https://api.v1.example.com:8443/a/b?x=1&y=2#frag"
    );
    assert.equal(extracted.protocol, "https");
    assert.equal(extracted.hostname, "api.v1.example.com");
    assert.equal(extracted.port, "8443");
    assert.equal(extracted.path, "/a/b");
    assert.equal(extracted.query, "?x=1&y=2");
    assert.equal(extracted.fragment, "#frag");
    assert.equal(Object.isFrozen(extracted), true);

    const credentialedUrl =
      window.AbudiDomainExtractor.extractDomain(
        "https://user:secret@example.com/private"
      );

    assert.equal(credentialedUrl.hostname, "example.com");
    assert.equal(credentialedUrl.path, "/private");
    assert.equal(
      JSON.stringify(credentialedUrl).includes("secret"),
      false
    );
    assert.equal(
      Object.values(credentialedUrl).some(value =>
        String(value).includes("secret")
      ),
      false,
      "Extracted URL fields must not expose embedded credentials."
    );
    assert.equal(
      Object.values(credentialedUrl).some(value =>
        String(value).includes("user")
      ),
      false,
      "Extracted URL fields must not expose embedded usernames."
    );

    const encodedCredentialUrl =
      window.AbudiDomainExtractor.extractDomain(
        "https://alice%40example.com:p%40ss%3Aword@example.com/secure"
      );

    assert.equal(encodedCredentialUrl.hostname, "example.com");
    assert.equal(encodedCredentialUrl.path, "/secure");
    assert.equal(
      Object.values(encodedCredentialUrl).some(value =>
        /alice|p%40ss|word/.test(String(value))
      ),
      false,
      "Encoded URL credentials must not appear in extracted fields."
    );
    assert.equal(
      Object.isFrozen(encodedCredentialUrl),
      true,
      "Credentialed URL results must retain the immutable result contract."
    );
    assert.deepEqual(
      Object.keys(encodedCredentialUrl).sort(),
      ["fragment", "hostname", "path", "port", "protocol", "query"].sort()
    );

    const queryAndFragmentCases = [
      {
        value: "https://example.com/path?",
        query: "none",
        fragment: "none"
      },
      {
        value: "https://example.com/path#",
        query: "none",
        fragment: "none"
      },
      {
        value: "https://example.com/path?x=1#part",
        query: "?x=1",
        fragment: "#part"
      }
    ];

    for (const testCase of queryAndFragmentCases) {
      const parsed = window.AbudiDomainExtractor.extractDomain(testCase.value);
      assert.equal(parsed.query, testCase.query);
      assert.equal(parsed.fragment, testCase.fragment);
    }

    assert.throws(
      () => window.AbudiDomainExtractor.extractDomain(""),
      error => error && error.message === "EMPTY_INPUT"
    );
    assert.throws(
      () => window.AbudiDomainExtractor.extractDomain("   "),
      error => error && error.message === "EMPTY_INPUT"
    );
    assert.throws(
      () => window.AbudiDomainExtractor.extractDomain("https://[invalid"),
      error => error instanceof window.TypeError || error.name === "TypeError"
    );

    for (const malformedDirectInput of [
      "https://example.com\\\\@evil.com",
      "example.com\\\\@evil.com"
    ]) {
      assert.throws(
        () => window.AbudiDomainExtractor.extractDomain(malformedDirectInput),
        error => error && error.message === "BACKSLASH_NOT_ALLOWED"
      );
    }

    assert.equal(
      window.AbudiDomainTLD.getTLD("https://api.v1.example.com"),
      "com"
    );
    assert.equal(
      window.AbudiDomainSubdomain.getSubdomain(
        "https://api.v1.example.com"
      ),
      "api.v1"
    );

    const publicSuffixCases = [
      {
        value: "https://shop.example.co.uk",
        suffix: "co.uk",
        registrable: "example.co.uk",
        subdomain: "shop",
        tld: "uk"
      },
      {
        value: "https://api.shop.example.co.uk",
        suffix: "co.uk",
        registrable: "example.co.uk",
        subdomain: "api.shop",
        tld: "uk"
      },
      {
        value: "https://www.example.com.au",
        suffix: "com.au",
        registrable: "example.com.au",
        subdomain: "www",
        tld: "au"
      },
      {
        value: "https://a.b.ck",
        suffix: "b.ck",
        registrable: "a.b.ck",
        subdomain: "none",
        tld: "ck"
      },
      {
        value: "https://foo.www.ck",
        suffix: "ck",
        registrable: "www.ck",
        subdomain: "foo",
        tld: "ck"
      },
      {
        value: "https://foo.city.kawasaki.jp",
        suffix: "kawasaki.jp",
        registrable: "city.kawasaki.jp",
        subdomain: "foo",
        tld: "jp"
      },
      {
        value: "https://project.alice.github.io",
        suffix: "github.io",
        registrable: "alice.github.io",
        subdomain: "project",
        tld: "io"
      },
      {
        value: "https://example.com",
        suffix: "com",
        registrable: "example.com",
        subdomain: "none",
        tld: "com"
      }
    ];

    assert.equal(
      window.AbudiPublicSuffixService.listVersion,
      "2026-11-27_12-48-40_UTC"
    );
    assert.ok(
      window.AbudiPublicSuffixList.rules.length > 10000,
      "The complete vendored PSL snapshot must be loaded."
    );

    for (const testCase of publicSuffixCases) {
      const analysis = window.AbudiPublicSuffixService.analyze(testCase.value);
      assert.equal(analysis.publicSuffix, testCase.suffix, testCase.value);
      assert.equal(analysis.registrableDomain, testCase.registrable, testCase.value);
      assert.equal(analysis.subdomain, testCase.subdomain, testCase.value);
      assert.equal(analysis.tld, testCase.tld, testCase.value);
      assert.equal(window.AbudiDomainTLD.getTLD(testCase.value), testCase.tld);
      assert.equal(window.AbudiDomainSubdomain.getSubdomain(testCase.value), testCase.subdomain);
    }

    assert.equal(
      window.AbudiPublicSuffixService.getRegistrableDomain("https://co.uk"),
      "none",
      "A public suffix alone must not be reported as a registrable domain."
    );

    const malformedExtensionInput = "https://example.com\\\\@evil.com";
    for (const [label, operation] of [
      ["TLD extension", () => window.AbudiDomainTLD.getTLD(malformedExtensionInput)],
      ["Subdomain extension", () => window.AbudiDomainSubdomain.getSubdomain(malformedExtensionInput)],
      ["Origin extension", () => window.AbudiDomainExtension.getOrigin(malformedExtensionInput)]
    ]) {
      assert.throws(
        operation,
        error => error && error.message === "BACKSLASH_NOT_ALLOWED",
        label + " must reject malformed backslash URLs consistently."
      );
    }

    const defaultPortCases = [
      {
        value: "https://example.com",
        port: "default",
        origin: "https://example.com"
      },
      {
        value: "http://example.com:80",
        port: "default",
        origin: "http://example.com"
      },
      {
        value: "https://example.com:443",
        port: "default",
        origin: "https://example.com"
      },
      {
        value: "https://example.com:8443",
        port: "8443",
        origin: "https://example.com:8443"
      }
    ];

    for (const testCase of defaultPortCases) {
      const base = window.AbudiDomainExtractor.extractDomain(testCase.value);

      assert.equal(base.port, testCase.port);
      assert.equal(
        window.AbudiDomainExtension.getOrigin(testCase.value),
        testCase.origin
      );
    }

    assert.equal(
      window.AbudiDomainSecurity.isSecure("https://example.com"),
      true
    );
    assert.equal(
      window.AbudiDomainSecurity.isSecure("http://example.com"),
      false
    );
    assert.throws(
      () => window.AbudiDomainSecurity.isSecure("https://example.com\\\\@evil.com"),
      error => error.message === "BACKSLASH_NOT_ALLOWED",
      "Malformed backslash URL must be rejected explicitly."
    );
    assert.throws(
      () => window.AbudiDomainExtractor.extractDomain("https://example.com\\\\@evil.com"),
      error => error.message === "BACKSLASH_NOT_ALLOWED",
      "Extractor and security extension must reject the same malformed URL."
    );
    assert.equal(
      window.AbudiDomainValidationService.validateInput("https://example.com\\\\@evil.com").valid,
      false,
      "Validation service must reject malformed URLs before extraction."
    );

    const specialHostCases = [
      {
        value: "https://localhost:3000",
        hostname: "localhost",
        tld: "none",
        subdomain: "none"
      },
      {
        value: "https://127.0.0.1:8080",
        hostname: "127.0.0.1",
        tld: "none",
        subdomain: "none"
      },
      {
        value: "https://[::1]:8080",
        hostname: "[::1]",
        tld: "none",
        subdomain: "none"
      }
    ];

    for (const testCase of specialHostCases) {
      const validation =
        window.AbudiDomainValidationService.validateInput(testCase.value);

      assert.equal(validation.valid, true);

      const base =
        window.AbudiDomainExtractor.extractDomain(testCase.value);

      assert.equal(base.hostname, testCase.hostname);
      assert.equal(
        window.AbudiDomainTLD.getTLD(testCase.value),
        testCase.tld
      );
      assert.equal(
        window.AbudiDomainSubdomain.getSubdomain(testCase.value),
        testCase.subdomain
      );
    }


    input.value = " HTTPS://Example.COM:443/path ";
    analyzeButton.click();
    assert.match(result.textContent, /Protocol: https/);
    assert.match(result.textContent, /Hostname: example\.com/);
    assert.match(result.textContent, /Port: default/);
    assert.match(result.textContent, /Path: \/path/);
    assert.match(result.textContent, /Origin: https:\/\/example\.com/);
    assert.match(result.textContent, /Secure: Yes/);

    const whitespaceValidation =
      window.AbudiDomainValidationService.validateInput(
        "   example.com   "
      );

    assert.equal(whitespaceValidation.valid, true);
    assert.equal(whitespaceValidation.value, "example.com");
    assert.equal(whitespaceValidation.message, "");
    assert.equal(Object.isFrozen(whitespaceValidation), true);

    const baselineButtonText = copyButton.textContent;

    input.value = "https://SUB.Example.COM:8443/path/to?q=1#top";
    analyzeButton.click();

    assert.match(result.textContent, /Protocol: https/);
    assert.match(result.textContent, /Hostname: sub\.example\.com/);
    assert.match(result.textContent, /Port: 8443/);
    assert.match(result.textContent, /Path: \/path\/to/);
    assert.match(result.textContent, /Query: \?q=1/);
    assert.match(result.textContent, /Fragment: #top/);
    assert.match(result.textContent, /Origin: https:\/\/sub\.example\.com:8443/);
    assert.match(result.textContent, /Secure: Yes/);
    assert.match(result.textContent, /TLD: com/);
    assert.match(result.textContent, /Subdomain: sub/);

    copyButton.click();
    await new Promise(resolve => setTimeout(resolve, 25));
    assert.equal(clipboardWrites, 1);
    assert.equal(clipboardPayloads[0], result.textContent);
    assert.equal(copyButton.textContent, "✅ Copied");

    shouldRejectClipboard = true;
    copyButton.click();
    await new Promise(resolve => setTimeout(resolve, 25));
    assert.equal(clipboardWrites, 2);
    assert.equal(window.__fallbackCopyCalls, 1);
    assert.equal(copyButton.textContent, "✅ Copied");

    shouldRejectClipboard = false;

    const originalNavigatorClipboard = window.navigator.clipboard;

    delete window.navigator.clipboard;

    assert.equal(
      await window.AbudiDomainClipboardService.copy("fallback-only"),
      true
    );
    assert.equal(window.__fallbackCopyCalls, 2);

    window.navigator.clipboard = originalNavigatorClipboard;

    const invalidClipboardValues = ["", "   ", null, undefined, 42];

    for (const value of invalidClipboardValues) {
      await assert.rejects(
        window.AbudiDomainClipboardService.copy(value),
        error =>
          error &&
          typeof error.message === "string" &&
          error.message === "CLIPBOARD_TEXT_INVALID"
      );
    }

    shouldRejectClipboard = true;
    window.__shouldThrowOnFallbackCopy = true;

    await assert.rejects(
      window.AbudiDomainClipboardService.copy("cleanup-test")
    );

    assert.equal(
      window.document.querySelectorAll("textarea").length,
      0,
      "Clipboard fallback must remove its temporary textarea after an error."
    );

    input.value = "example.com";
    analyzeButton.click();
    assert.match(result.textContent, /Hostname: example\.com/);

    shouldRejectClipboard = true;
    window.__shouldThrowOnFallbackCopy = true;
    copyButton.click();
    await new Promise(resolve => setTimeout(resolve, 25));

    assert.equal(
      copyButton.textContent,
      "❌ Copy failed",
      "Copy action must show failure feedback when both clipboard paths fail."
    );
    assert.equal(
      window.document.querySelectorAll("textarea").length,
      0,
      "Failed copy action must clean up the fallback textarea."
    );

    window.__shouldThrowOnFallbackCopy = false;
    shouldRejectClipboard = false;

    shouldRejectClipboard = true;
    window.__fallbackCopyShouldReturnFalse = true;
    assert.equal(
      await window.AbudiDomainClipboardService.copy("fallback-rejected"),
      false,
      "Clipboard fallback must report false when execCommand rejects the copy."
    );
    assert.equal(
      window.document.querySelectorAll("textarea").length,
      0,
      "Fallback returning false must still remove its temporary textarea."
    );
    window.__fallbackCopyShouldReturnFalse = false;
    shouldRejectClipboard = false;

    input.value = "example.com";
    analyzeButton.click();
    shouldRejectClipboard = true;
    window.__fallbackCopyShouldReturnFalse = true;
    copyButton.click();
    await new Promise(resolve => setTimeout(resolve, 25));
    assert.equal(
      copyButton.textContent,
      "❌ Copy failed",
      "The copy action must report failure when the fallback returns false."
    );
    assert.equal(
      window.document.querySelectorAll("textarea").length,
      0,
      "A rejected fallback copy must clean up its temporary textarea."
    );
    shouldRejectClipboard = false;
    window.__fallbackCopyShouldReturnFalse = false;

    clearButton.click();
    assert.equal(input.value, "");
    assert.equal(result.textContent, "Waiting for domain input...");

    input.value = "http://example.com";
    analyzeButton.click();

    assert.match(result.textContent, /Protocol: http/);
    assert.match(result.textContent, /Hostname: example\.com/);
    assert.match(result.textContent, /Port: default/);
    assert.match(result.textContent, /Path: \/\n/);
    assert.match(result.textContent, /Query: none/);
    assert.match(result.textContent, /Fragment: none/);
    assert.match(result.textContent, /Secure: No/);
    assert.match(result.textContent, /Subdomain: none/);

    input.value = "https://";
    analyzeButton.click();
    assert.match(result.textContent, /Please enter a valid domain or URL/);

    input.value = "ftp://example.com";
    analyzeButton.click();
    assert.match(result.textContent, /Please enter a valid domain or URL/);

    input.value = "file://example.com";
    analyzeButton.click();
    assert.match(result.textContent, /Please enter a valid domain or URL/);

    const invalidDomainInputs = [
      "mailto:user@example.com",
      "user@example.com",
      "javascript:123",
      "javascript:alert(1)",
      "http:example.com",
      "https://alice:secret@example.com",
      "https://example.com\u0001.evil"
    ];

    for (const invalidInput of invalidDomainInputs) {
      const validation =
        window.AbudiDomainValidationService.validateInput(invalidInput);
      assert.equal(
        validation.valid,
        false,
        `Ambiguous or unsafe domain input must be rejected: ${JSON.stringify(invalidInput)}`
      );
    }

    for (const validInput of [
      "example.com",
      "https://example.com/path",
      "example.com:8080/path",
      "localhost:3000",
      "127.0.0.1:8080",
      "[::1]:8080"
    ]) {
      assert.equal(
        window.AbudiDomainValidationService.validateInput(validInput).valid,
        true,
        `Valid HTTP(S) host input must remain accepted: ${validInput}`
      );
    }

    input.value =
      "example.com/path?access_token=domain-secret&mode=read#token=fragment-secret";
    analyzeButton.click();
    assert.doesNotMatch(result.textContent, /domain-secret|fragment-secret/);
    assert.match(result.textContent, /access_token=\[REDACTED\]/);
    assert.match(result.textContent, /token=\[REDACTED\]/);

    input.value = "";
    analyzeButton.click();
    assert.match(result.textContent, /Please enter a valid domain or URL/);

    copyButton.click();
    await new Promise(resolve => setTimeout(resolve, 25));
    assert.equal(
      result.textContent,
      "Please enter a valid domain or URL.\nExample: example.com"
    );

    assert.throws(
      () => window.AbudiDomainUI.setTemporaryButtonText(null, "invalid"),
      error => error && error.message === "UI_BUTTON_NOT_READY"
    );

    const unrelatedButton = window.document.createElement("button");
    unrelatedButton.textContent = "Keep this text";
    window.AbudiDomainUI.setTemporaryButtonText(unrelatedButton, "temporary", 20);
    assert.equal(unrelatedButton.textContent, "temporary");
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.equal(unrelatedButton.textContent, "Keep this text");

    window.AbudiDomainUI.setTemporaryButtonText(copyButton, "first", 20);
    await new Promise(resolve => setTimeout(resolve, 10));
    window.AbudiDomainUI.setTemporaryButtonText(copyButton, "second", 30);
    await new Promise(resolve => setTimeout(resolve, 15));
    assert.equal(copyButton.textContent, "second");
    await new Promise(resolve => setTimeout(resolve, 25));
    assert.equal(copyButton.textContent, baselineButtonText);

    window.AbudiDomainUI.setTemporaryButtonText(
      unrelatedButton,
      "timed text",
      30
    );
    unrelatedButton.textContent = "Changed externally";
    await new Promise(resolve => setTimeout(resolve, 40));
    assert.equal(
      unrelatedButton.textContent,
      "Changed externally",
      "Temporary feedback must not overwrite text changed by another action."
    );

    const { dnsButton, dnssecDoSelect, dnssecCdSelect } = window.AbudiDomainDOM.getElements();
    assert.ok(dnsButton, "DNS lookup control must be present.");
    assert.ok(dnssecDoSelect, "DNSSEC DO control must be present.");
    assert.ok(dnssecCdSelect, "DNSSEC CD control must be present.");
    assert.equal(dnssecDoSelect.value, "true");
    assert.equal(dnssecCdSelect.value, "false");

    // Exercise the real DNS and Public Suffix modules together before replacing
    // DNS with a UI mock below.
    const realDNSService = window.AbudiDNSIntelligence;
    assert.equal(
      realDNSService.normalizeHostname(
        "https://shop.example.co.uk/private/path?token=must-not-leak"
      ),
      "shop.example.co.uk",
      "DNS normalization must preserve the registrable hostname under a multi-label public suffix."
    );
    assert.equal(
      realDNSService.normalizeHostname("https://bücher.com/private"),
      "xn--bcher-kva.com",
      "DNS normalization must produce the same ASCII IDN form as the Public Suffix engine."
    );

    let publicSuffixFetchCalls = 0;
    await assert.rejects(
      realDNSService.lookup("https://co.uk", {
        types: ["A"],
        fetchImpl: async () => {
          publicSuffixFetchCalls += 1;
          throw new Error("PUBLIC_SUFFIX_MUST_NOT_BE_QUERIED");
        }
      }),
      error => error && error.message === "DNS_REQUIRES_REGISTRABLE_DOMAIN",
      "A public suffix alone must be rejected before any DNS request."
    );
    assert.equal(
      publicSuffixFetchCalls,
      0,
      "The DNS transport must not be called for a public suffix without a registrable domain."
    );

    const integratedDNSReport = await realDNSService.lookup(
      "https://shop.example.co.uk/private/path?token=must-not-leak#secret",
      {
        types: ["A"],
        fetchImpl: async (requestUrl, options) => {
          publicSuffixFetchCalls += 1;
          const request = new URL(requestUrl);
          assert.equal(request.hostname, "dns.google");
          assert.equal(request.searchParams.get("name"), "shop.example.co.uk");
          assert.equal(request.searchParams.get("type"), "A");
          assert.equal(request.searchParams.get("do"), "true");
          assert.equal(request.searchParams.get("cd"), "false");
          assert.equal(options.credentials, "omit");
          assert.equal(options.referrerPolicy, "no-referrer");

          const payload = {
            Status: 0,
            Question: [{ name: "shop.example.co.uk.", type: 1 }],
            Answer: [{
              name: "shop.example.co.uk.",
              type: 1,
              TTL: 60,
              data: "192.0.2.44"
            }]
          };
          const encoded = new window.Uint8Array(
            new TextEncoder().encode(JSON.stringify(payload))
          );
          let consumed = false;
          return {
            ok: true,
            headers: {
              get(name) {
                if (name.toLowerCase() === "content-type") {
                  return "application/dns-json; charset=UTF-8";
                }
                if (name.toLowerCase() === "content-length") {
                  return String(encoded.byteLength);
                }
                return null;
              }
            },
            body: {
              getReader() {
                return {
                  async read() {
                    if (consumed) return { done: true };
                    consumed = true;
                    return { done: false, value: encoded };
                  },
                  async cancel() {},
                  releaseLock() {}
                };
              }
            }
          };
        }
      }
    );
    assert.equal(publicSuffixFetchCalls, 1);
    assert.equal(integratedDNSReport.complete, true);
    assert.equal(integratedDNSReport.hostname, "shop.example.co.uk");
    assert.equal(integratedDNSReport.records[0].data, "192.0.2.44");

    let dnsLookupHostname = "";
    let dnsLookupOptions = null;
    let dnsLookupCalls = 0;
    window.AbudiDNSIntelligence = Object.freeze({
      lookup: async (hostname, options = {}) => {
        dnsLookupHostname = hostname;
        dnsLookupOptions = options;
        dnsLookupCalls += 1;
        return Object.freeze({ hostname });
      },
      format: report => "DNS Mock Report: " + report.hostname
    });

    input.value = "https://example.com/private/path?token=must-not-be-sent";
    dnsButton.click();
    await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(dnsLookupHostname, "example.com");
    assert.equal(dnsLookupOptions.dnssec.do, true);
    assert.equal(dnsLookupOptions.dnssec.cd, false);
    assert.match(result.textContent, /DNS Mock Report: example\.com/);
    assert.equal(dnsButton.disabled, false);
    assert.equal(dnsButton.textContent, "Resolve DNS Records");

    dnssecDoSelect.value = "false";
    dnssecCdSelect.value = "true";
    dnsButton.click();
    await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(dnsLookupOptions.dnssec.do, false);
    assert.equal(dnsLookupOptions.dnssec.cd, true);
    assert.equal(dnssecDoSelect.disabled, false);
    assert.equal(dnssecCdSelect.disabled, false);
    const callsBeforeInvalidSetting = dnsLookupCalls;
    dnssecDoSelect.value = "invalid";
    dnsButton.click();
    assert.equal(dnsLookupCalls, callsBeforeInvalidSetting);
    assert.equal(result.textContent, "DNSSEC request settings are invalid.");
    dnssecDoSelect.value = "true";
    dnssecCdSelect.value = "false";

    input.value = "different.example.net";
    input.dispatchEvent(new window.Event("input", { bubbles: true }));
    assert.equal(
      result.textContent,
      "DNS results cleared because hostname changed. Run DNS lookup again.",
      "A completed result must be invalidated as soon as the queried hostname changes."
    );

    let resolveStaleLookup;
    let staleSignal;
    window.AbudiDNSIntelligence = Object.freeze({
      lookup: (hostname, options = {}) => {
        return new Promise(resolve => {
          staleSignal = options.signal;
          resolveStaleLookup = () => resolve(Object.freeze({ hostname }));
        });
      },
      format: report => "DNS Mock Report: " + report.hostname
    });

    input.value = "old.example.com";
    dnsButton.click();
    await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(dnsButton.disabled, true);
    assert.equal(dnssecDoSelect.disabled, true);
    assert.equal(dnssecCdSelect.disabled, true);
    assert.equal(staleSignal.aborted, false);

    input.value = "new.example.com";
    input.dispatchEvent(new window.Event("input", { bubbles: true }));

    const inputChangedMessage =
      "DNS lookup cancelled because the hostname changed.";
    assert.equal(staleSignal.aborted, true);
    assert.equal(dnsButton.disabled, false);
    assert.equal(dnssecDoSelect.disabled, false);
    assert.equal(dnssecCdSelect.disabled, false);
    assert.equal(result.textContent, inputChangedMessage);

    // Deliberately resolve despite abort: the UI request token must reject stale data.
    resolveStaleLookup();
    await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(
      result.textContent,
      inputChangedMessage,
      "A late DNS response must not overwrite the result after the hostname changes."
    );

    console.log("Domain Extractor smoke test: PASS");
  } finally {
    dom.window.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
