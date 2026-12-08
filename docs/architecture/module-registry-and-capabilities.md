# Module Registry and Capability Policy

Status: capability declarations and policy preflight are implemented; module execution and isolation are not yet implemented.

## Current platform layers

1. **Application shell** — the current HTML host, navigation, and lifecycle of the browser page.
2. **Tool Registry** — stable IDs, categories, display metadata, execution mode, privacy mode, declared capabilities, and module API version.
3. **Capability Declaration Policy** — validates that declared capabilities are known and consistent with the privacy classification. It does not grant runtime authority.
4. **Shared Tool Contracts** — common input validators, error envelopes, result envelopes, and sync/async capture helpers.
5. **Tool engines** — existing OSINT, parsing, hashing, validation, DNS, and DNSSEC functionality.

## Capability vocabulary

- `network.dns`, `network.http`
- `clipboard.write`
- `file.read`, `file.write`
- `crypto.digest`, `crypto.random`
- `ai.local-inference`, `ai.remote-inference`

Declarations are explicit and unknown or duplicate capabilities are rejected. Local modules cannot declare external-network capabilities. External-request modules must declare an external capability. Remote-service modules must declare an HTTP or remote-inference capability.

**Runtime authorization is not implemented.** The earlier caller-supplied `authorize(manifest, grants)` and `createCapabilityContext(manifest, grants, providers)` helpers were removed because a caller-supplied grant list is not host-owned authority. The declaration policy must not be treated as permission enforcement. A future host authorization layer must own the grant catalogue and provider bindings, accept no grants from the module, and be independently tested.

## Module manifest contract

A future module using `mode: "module"` must provide a unique stable ID and category, a safe `tools/...` entrypoint, a semantic version, `apiVersion: 1`, a privacy classification, and an explicit capability list.

The registry stores metadata; it does not yet load or execute module code. A module entrypoint is not automatically trusted merely because it was registered.

## Shared service dependencies

Tools declare `serviceDependencies` separately from direct capabilities. Each dependency is an object containing a stable service ID and required `apiVersion`. Services declare a semantic `version` and integer `apiVersion`. The registry rejects unknown or duplicate service IDs, invalid versions, and incompatible API versions. Dependency descriptors are frozen.

Current built-in declarations:

- Every built-in tool depends on the shared `clipboard` service.
- `domain-extractor` additionally depends on `dns-intelligence`.
- Service registration happens before tool registration, so invalid dependency references fail during registry construction or module registration.

The registry's `resolveServiceContracts(toolId)` returns the compatible, versioned service descriptors required by that tool. This is contract resolution only: it does not prove that an implementation is loaded, inject a provider, or authorize runtime access. Provider readiness and host-owned grants remain separate future gates.

## Security boundary

The current policy is a **declaration validator only**. It does not authorize calls, create capability contexts, or expose provider functions. No runtime capability gate is currently active. JavaScript running in the same page can access browser globals directly; declaration metadata is not a security sandbox and must not be used to execute untrusted third-party code.

Before third-party plugins are supported, execution must move behind an actual isolation boundary (for example, a carefully designed sandboxed iframe or Worker with a narrow message protocol), with explicit lifecycle, cancellation, time/resource limits, validated messages, and no direct access to secrets. Remote AI credentials must remain server-side; never embed provider API keys in browser modules.

## Closure requirements

- Unit tests for invalid privacy/capability declarations.
- Future host-authorization tests must prove grants are selected by the host, cannot be supplied by modules, and expose only explicitly approved providers.
- Registry tests for versioned module manifests and DOM/category consistency.
- Full repository regression CI on the exact final commit.
- A separate, reviewed module execution/isolation design before enabling executable external plugins.


## Host grant catalogue preflight

`tool-host-grants-v1-0.js` adds a host-maintained immutable allowlist for the current twelve built-in tools. `AbudiToolHostGrantCatalogue.evaluatePreflight(toolId)` derives required capabilities from the registered tool and its version-compatible service dependencies, then compares them with the host allowlist. Caller-supplied grant lists are rejected; tools without an explicit entry fail closed.

**Security limitation:** this is decision-only policy preflight. It does not authenticate the invocation source, expose or guard provider functions, execute tools, or stop same-page JavaScript from calling browser APIs directly. Runtime authorization and module isolation remain unimplemented.
