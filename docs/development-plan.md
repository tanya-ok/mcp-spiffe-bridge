# Roadmap

A small transport library for short-lived workload identity and fail-closed mTLS for MCP servers. The sibling authorization project owns orchestration and the FHIR project owns its domain tools.

## Done

- TLS transport with lifecycle tests, credential expiry and stream-loss refusal, and request-local verified caller context.
- Federation with per-trust-domain chain binding and experimental CRL scopes.
- Durable audit sink with a rate-limited handshake channel.
- Workload API reconnect, drain rotation, readiness and metrics hooks.
- Bounded and tested MCP SDK range and package verification.
- Real two-domain [SPIRE bench](spire-bench.md) and an integration with the shared FHIR gateway (see the [integration and lifecycle guide](kubernetes-lab.md)).

## Next

- Close the remaining items in [production readiness](production-readiness.md).
- Keep user authorization and token verification in the consuming gateway; this library authenticates the acting workload.
- Support an optional human login provider in the consuming gateway.
