// Abudi Domain Extractor Contracts v1.9
(() => {
  "use strict";

  const MODULE_CONTRACTS = Object.freeze([
    Object.freeze({
      errorCode: "DOMAIN_ERRORS_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDomainErrors?.getStartupErrorMessage
      ])
    }),
    Object.freeze({
      errorCode: "DOMAIN_DOM_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDomainDOM?.getElements,
        () => window.AbudiDomainDOM?.validateElements
      ])
    }),
    Object.freeze({
      errorCode: "DOMAIN_EXTRACTOR_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDomainExtractor?.extractDomain
      ])
    }),
    Object.freeze({
      errorCode: "DOMAIN_EXTENSION_NOT_READY",
      checks: Object.freeze([() => window.AbudiDomainExtension?.getOrigin])
    }),
    Object.freeze({
      errorCode: "DOMAIN_SECURITY_EXTENSION_NOT_READY",
      checks: Object.freeze([() => window.AbudiDomainSecurity?.isSecure])
    }),
    Object.freeze({
      errorCode: "PUBLIC_SUFFIX_LIST_NOT_READY",
      checks: Object.freeze([]),
      validate: () =>
        typeof window.AbudiPublicSuffixList?.version === "string" &&
        window.AbudiPublicSuffixList.version.length > 0 &&
        Array.isArray(window.AbudiPublicSuffixList?.rules) &&
        window.AbudiPublicSuffixList.rules.length > 0
    }),
    Object.freeze({
      errorCode: "PUBLIC_SUFFIX_SERVICE_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiPublicSuffixService?.analyze,
        () => window.AbudiPublicSuffixService?.getPublicSuffix,
        () => window.AbudiPublicSuffixService?.getRegistrableDomain,
        () => window.AbudiPublicSuffixService?.getTLD,
        () => window.AbudiPublicSuffixService?.getSubdomain
      ])
    }),
    Object.freeze({
      errorCode: "DOMAIN_TLD_EXTENSION_NOT_READY",
      checks: Object.freeze([() => window.AbudiDomainTLD?.getTLD])
    }),
    Object.freeze({
      errorCode: "DOMAIN_SUBDOMAIN_EXTENSION_NOT_READY",
      checks: Object.freeze([() => window.AbudiDomainSubdomain?.getSubdomain])
    }),
    Object.freeze({
      errorCode: "DOMAIN_UI_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDomainUI?.formatExtended,
        () => window.AbudiDomainUI?.setTemporaryButtonText
      ])
    }),
    Object.freeze({
      errorCode: "DOMAIN_VALIDATION_SERVICE_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDomainValidationService?.validateInput,
        () => window.AbudiDomainValidationService?.createInvalidResult
      ])
    }),
    Object.freeze({
      errorCode: "DOMAIN_RESULT_SERVICE_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDomainResultService?.getText,
        () => window.AbudiDomainResultService?.setText
      ])
    }),
    Object.freeze({
      errorCode: "DOMAIN_CLIPBOARD_SERVICE_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDomainClipboardService?.copy
      ])
    }),
    Object.freeze({
      errorCode: "DNSSEC_NSEC_COVERAGE_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDNSSECNsecCoverage?.compareCanonicalNames,
        () => window.AbudiDNSSECNsecCoverage?.nsecCoversName,
        () => window.AbudiDNSSECNsecCoverage?.evaluateNsecCoverage,
        () => window.AbudiDNSSECNsecCoverage?.evaluateNsecNoDataProof
      ])
    }),
    Object.freeze({
      errorCode: "DNSSEC_NSEC3_HASH_RANGE_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDNSSECNsec3HashRange?.canonicalWireName,
        () => window.AbudiDNSSECNsec3HashRange?.decodeBase32hex,
        () => window.AbudiDNSSECNsec3HashRange?.encodeBase32hex,
        () => window.AbudiDNSSECNsec3HashRange?.compareHashes,
        () => window.AbudiDNSSECNsec3HashRange?.hashOwnerName,
        () => window.AbudiDNSSECNsec3HashRange?.nsec3CoversHash,
        () => window.AbudiDNSSECNsec3HashRange?.evaluateNsec3Coverage,
        () => window.AbudiDNSSECNsec3HashRange?.deriveNextCloserName,
        () => window.AbudiDNSSECNsec3HashRange?.evaluateClosestEncloserProof,
        () => window.AbudiDNSSECNsec3HashRange?.evaluateNsec3NameErrorProof,
        () => window.AbudiDNSSECNsec3HashRange?.evaluateNsec3NoDataProof
      ])
    }),
    Object.freeze({
      errorCode: "DNSSEC_NSEC3_PARAM_CONSISTENCY_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDNSSECNsec3ParamConsistency?.evaluate
      ])
    }),
    Object.freeze({
      errorCode: "DNSSEC_DS_DNSKEY_MATCHING_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDNSSECDsDnskeyMatching?.canonicalWireName,
        () => window.AbudiDNSSECDsDnskeyMatching?.calculateKeyTag,
        () => window.AbudiDNSSECDsDnskeyMatching?.evaluate
      ])
    }),
    Object.freeze({
      errorCode: "DOMAIN_DNS_INTELLIGENCE_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDNSIntelligence?.lookup,
        () => window.AbudiDNSIntelligence?.format
      ])
    }),
    Object.freeze({
      errorCode: "DNSSEC_RRSET_CANONICALIZATION_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDNSSECRrsetCanonicalization?.canonicalWireName,
        () => window.AbudiDNSSECRrsetCanonicalization?.canonicalizeARecordSet,
        () => window.AbudiDNSSECRrsetCanonicalization?.canonicalizeARecordSetFromParsedResponse,
        () => window.AbudiDNSSECRrsetCanonicalization?.deriveCanonicalOwnerName
      ])
    }),
    Object.freeze({
      errorCode: "DOMAIN_ACTIONS_NOT_READY",
      checks: Object.freeze([
        () => window.AbudiDomainActions?.bindAllActions
      ])
    })
  ]);

  function validateContract(contract) {
    const methodsReady = contract.checks.every(
      check => typeof check() === "function"
    );
    let dataReady = true;

    if (typeof contract.validate === "function") {
      try {
        dataReady = contract.validate() === true;
      } catch {
        dataReady = false;
      }
    }

    if (!methodsReady || !dataReady) {
      throw new Error(contract.errorCode);
    }
  }

  function validateModules() {
    MODULE_CONTRACTS.forEach(validateContract);
  }

  window.AbudiDomainContracts = Object.freeze({
    version: "1.10.1",
    validateModules
  });
})();
