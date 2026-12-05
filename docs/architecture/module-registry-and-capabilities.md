# Module Registry and Capability Policy

Status: capability declarations and policy preflight are implemented; module execution and isolation are not yet implemented.

## Current platform layers

1. **Application shell** — the current HTML host, navigation, and lifecycle of the browser page.
2. **Tool Registry** — stable IDs, categories, display metadata, execution mode, privacy mode, declared capabilities, and module API version.
3. **Capability Policy** — validates that declarations match privacy mode and checks explicit grants before a capability context is created.
4. **Shared Tool Contracts** — common input validators, error envelopes, result envelopes, and sync/async capture helpers.
5. **Tool engines** — existing OSINT, parsing, hashing, validation, DNS, and DNSSEC functionality.

## Capability vocabulary

- `network.dns`, `network.http`
- `clipboard.write`
- `file.read`, `file.write`
- `crypto.digest`, `crypto.random`
- `ai.local-inference`, `ai.remote-inference`

Declarations are explicit and unknown or duplicate capabilities are rejected. Local modules cannot declare external-network capabilities. External-request modules must declare an external capability. Remote-service modules must declare an HTTP or remote-inference capability.

## Module manifest contract

A future module using `mode: "module"` must provide a unique stable ID and category, a safe `tools/...` entrypoint, a semantic version, `apiVersion: 1`, a privacy classification, and an explicit capability list.

The registry stores metadata; it does not yet load or execute module code. A module entrypoint is not automatically trusted merely because it was registered.

## Shared service dependencies

Tools declare `serviceDependencies` separately from direct capabilities. The registry validates each dependency against a service that is already registered, rejects unknown or duplicate service IDs, and freezes the dependency list. This records integration requirements without coupling one tool to another tool's implementation.

Current built-in declarations:

- Every built-in tool depends on the shared `clipboard` service.
- `domain-extractor` additionally depends on `dns-intelligence`.
- Service registration happens before tool registration, so invalid dependency references fail during registry construction or module registration.

This remains a metadata and preflight contract. It does not yet inject service implementations or enforce runtime access; that belongs to a later, separately tested execution layer.

## Security boundary

The current policy is a **cooperative in-process gate** for trusted first-party modules. The capability context only exposes the granted, declared provider functions. JavaScript running in the same page can still access browser globals directly; this mechanism is not a security sandbox and must not be used to execute untrusted third-party code.

Before third-party plugins are supported, execution must move behind an actual isolation boundary (for example, a carefully designed sandboxed iframe or Worker with a narrow message protocol), with explicit lifecycle, cancellation, time/resource limits, validated messages, and no direct access to secrets. Remote AI credentials must remain server-side; never embed provider API keys in browser modules.

## Closure requirements

- Unit tests for invalid privacy/capability combinations, grants, and capability exposure.
- Registry tests for versioned module manifests and DOM/category consistency.
- Full repository regression CI on the exact final commit.
- A separate, reviewed module execution/isolation design before enabling executable external plugins.
