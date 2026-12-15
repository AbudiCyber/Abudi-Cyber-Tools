# Execution Lifecycle Contract

Status: design specification only. No module loader, scheduler, or execution engine is enabled by this document.

## Purpose

Define the host-owned lifecycle that a future first-party module must pass before any module code is invoked. This contract is deliberately separate from registration metadata and capability declarations.

The current registry can describe a module and resolve versioned service contracts. It does not execute modules, prove provider readiness, inject service implementations, authorize runtime capabilities, or create a security boundary. The current capability declaration policy validates metadata only; the host-owned grant catalogue and provider-binding layer are not implemented.

## Lifecycle states

| State | Meaning | Permitted next state |
| --- | --- | --- |
| `registered` | Immutable metadata is present in the registry. | `validated`, `failed` |
| `validated` | Manifest, API version, dependencies, and input/output contract passed validation. | `ready`, `failed` |
| `ready` | Host-owned providers and execution limits are resolved. No module code has run yet. | `running`, `disposed` |
| `running` | Exactly one execution attempt owns this execution context. | `succeeded`, `failed`, `cancelling` |
| `cancelling` | Cancellation has been requested; the host is waiting only within a bounded cleanup window. | `cancelled`, `failed` |
| `succeeded` | A validated result was committed for this execution ID. | `disposed` |
| `failed` | A normalized failure was committed. | `disposed` |
| `cancelled` | The host discarded the execution result after cancellation. | `disposed` |
| `disposed` | Execution resources and references were released. Terminal state. | none |

A validation or provider-resolution failure must never enter `running`. Terminal states are immutable. Repeated cancellation and disposal calls must be idempotent.

## Required transition invariants

1. **Host-owned authority:** the host selects grants and provider implementations. A module manifest may request capabilities but cannot grant them to itself.
2. **Dependency readiness:** every declared service dependency must resolve to a registered, compatible service before the execution enters `ready`. Missing or incompatible services fail closed.
3. **Least privilege:** the execution context contains only the providers explicitly granted by the host and required by the validated manifest. Provider maps and capability lists are immutable.
4. **No ambient authority claim:** an in-page capability context is cooperative API discipline, not isolation. Same-realm JavaScript can still reach browser globals. Do not execute untrusted code in the main page.
5. **Single terminal commit:** only the current execution ID may publish a result. Late completions from timed-out, cancelled, superseded, or disposed executions are discarded.
6. **Bounded work:** each execution has host-defined time, memory/size, and concurrency limits. A module cannot raise its own limits.
7. **Validated boundary data:** input and output cross the host boundary through versioned schemas, bounded payload sizes, and explicit serialization rules. Reject functions, DOM nodes, cyclic structures, and unsupported object prototypes.
8. **Secret minimization:** secrets never enter browser module manifests, UI state, logs, or client-side provider maps. Remote credentials remain server-side.
9. **Deterministic cleanup:** cancellation, failure, success, and timeout all release listeners, timers, streams, provider references, and temporary resources.
10. **Privacy transparency:** any external request must be declared before execution, and the user-facing disclosure must identify the external destination and data being transmitted.

## Execution request envelope

The host creates an execution request; modules do not choose its authority fields.

Required host-owned fields:

- `executionId`: unique, opaque identifier for one attempt.
- `toolId` and immutable module version.
- `apiVersion`: exact supported host-module contract version.
- `input`: schema-validated, bounded data.
- `grantedCapabilities`: host-selected subset of declared capabilities.
- `serviceBindings`: resolved host-owned providers for declared service dependencies only.
- `deadline`: host-enforced deadline.
- `abortSignal`: host-owned cancellation signal.

A module response must echo the execution ID and API version. The host rejects mismatches and late responses. No module-provided field may override the host's grants, deadline, privacy classification, or service bindings.

## Failure categories

Normalize failures into stable categories without exposing raw provider errors to the UI:

- `validation`: manifest, input, or output contract rejected.
- `dependency`: service missing, incompatible, or unavailable.
- `authorization`: one or more requested capabilities not granted.
- `timeout`: host deadline elapsed.
- `cancelled`: host or user cancelled the attempt.
- `resource-limit`: payload, memory, or concurrency budget exceeded.
- `execution`: module operation failed.
- `protocol`: invalid, malformed, mismatched, or late response.

Diagnostic logs may include execution ID, tool ID, module version, category, and stable error code. They must not include passwords, tokens, raw private input, file contents, or provider credentials.

## Cancellation and concurrency semantics

- Cancellation is cooperative for trusted in-process modules and therefore cannot forcibly stop arbitrary synchronous JavaScript.
- The host must suppress any result that arrives after cancellation or deadline expiry, even if the underlying promise later resolves.
- Cleanup has a finite host-defined grace period. A cleanup timeout is recorded; it must not block the UI indefinitely.
- The default policy is one active execution per tool instance. Parallel execution requires an explicit concurrency declaration and independent execution contexts.
- A new execution must not silently overwrite an earlier execution's result. The host uses execution IDs and an explicit supersession policy.

## Isolation requirement before external modules

The lifecycle above is not sufficient for untrusted third-party JavaScript. Before external modules are supported, the platform needs a separately reviewed isolation design, such as a sandboxed iframe or Worker with a narrow message protocol, origin restrictions where applicable, bounded messages, and no ambient access to application secrets. The isolation design must be tested independently; a registry entrypoint or capability declaration is never proof of isolation.

## Required tests before implementation is accepted

1. State-transition table tests: every allowed transition and every forbidden transition.
2. Terminal-state immutability and idempotent cancellation/disposal tests.
3. Dependency resolution tests for missing, incompatible, and unavailable services.
4. Host-owned grant tests proving a module cannot self-authorize.
5. Provider exposure tests proving undeclared providers are absent.
6. Execution-ID race tests: stale success, stale failure, cancellation, timeout, and supersession.
7. Input/output schema, serialization, and payload-size boundary tests.
8. Cleanup tests for listeners, timers, streams, and provider references on every terminal path.
9. Concurrency tests for default serialization and any explicitly supported parallel mode.
10. Isolation tests before any untrusted module is loaded.

## Explicit non-goals for this phase

- Do not load or execute new modules.
- Do not activate AI or remote inference.
- Do not enable third-party plugins.
- Do not claim that current capability metadata is a browser sandbox.
- Do not change production configuration or deployment settings.


## Host grant catalogue status

The immutable host grant catalogue provides decision-only preflight for the current built-in tools. It creates no execution context and enforces no browser permissions. Trusted host invocation identity, provider binding, runtime enforcement, and code isolation remain future requirements before executable external modules or third-party plugins are enabled.
