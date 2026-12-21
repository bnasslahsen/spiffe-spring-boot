---
description: "Use SPIFFE Spring Boot with a SPIRE agent or any other SPIFFE Workload API implementation, and how the starter picks its identity source."
---

# Backends: SPIRE and other Workload API implementations

The starter does not issue identities; it consumes them. It talks to any agent that implements the standard [SPIFFE Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md).

<!-- cols: 1,2,2 -->
| Backend | Use it when | What the app needs |
|---------------|-----------------------------|-----------------------------|
| [SPIRE](#spire) | You run SPIRE, the CNCF reference implementation, on VMs or Kubernetes. | The starter, plus access to the agent socket. |
| [Other Workload API implementations](#other-agents) | Another agent serves the SPIFFE Workload API on the node. | The starter, plus access to the agent socket. |

## SPIRE

Run the SPIRE agent on each node and register your workloads with the SPIRE server as usual. The starter finds the agent socket at any of the well-known SPIRE paths, including the one the [SPIFFE CSI driver](https://github.com/spiffe/spiffe-csi) mounts:

- `/tmp/spire-agent/public/api.sock`
- `/run/spire/sockets/agent.sock`
- `/run/spire/agent-sockets/api.sock`
- `/spiffe-workload-api/spire-agent.sock`

Anywhere else, set `SPIFFE_ENDPOINT_SOCKET` (the standard SPIFFE variable) or `spiffe.workload-api.socket`.

If the agent issues several SVIDs to the same workload, pick one with `spiffe.workload-api.svid-hint`. If the agent restarts, the starter reconnects with exponential backoff up to `spiffe.workload-api.max-backoff`, and the last good SVID stays in use meanwhile.

## Other Workload API implementations { #other-agents }

Any SPIFFE Workload API implementation works, so nothing changes in the application. The starter only probes SPIRE's default socket paths; for any other path, set `SPIFFE_ENDPOINT_SOCKET`, `spiffe.workload-api.socket`, or `spiffe.workload-api.known-sockets`.

## Precedence

When several sources are possible, the starter uses the first that applies:

1. a `SpiffeIdentitySource` bean the application defines itself;
2. the socket in `spiffe.workload-api.socket`;
3. the socket in `SPIFFE_ENDPOINT_SOCKET`;
4. the first well-known socket path that exists.

If none applies, no identity source is created and every SPIFFE feature stays off.

### Making the agent mandatory { #required }

`spiffe.workload-api.required` decides what a missing agent means:

<!-- cols: 1,4 -->
| Value | Behaviour |
|---------------|---------------------------------------------------------|
| `true` | The identity source is always created. Startup waits for the socket to appear, then for the first SVID, within one `spiffe.workload-api.init-timeout`, and fails otherwise. |
| `false` | The app starts without SPIFFE when no socket is found, whatever else is configured. |
| unset | As `false`, except that startup fails when an allow-list, a rule per path or a JWT audience is configured (`spiffe.mtls.server.allowed-ids`, `spiffe.mtls.server.rules`, `spiffe.ssl.allowed-ids`, `spiffe.ssl.bundles.<name>.allowed-ids`, `spiffe.jwt.resource-server.audiences`), or the application defines a `SpiffeAuthorizationPolicy` bean, since nothing would enforce it. This can only happen on the known-socket fallback: with `spiffe.workload-api.socket` or `SPIFFE_ENDPOINT_SOCKET` set, the identity source is always created and startup fails without an SVID. |

Set it to `true` when you build with Spring AOT or as a native image. Those decide which beans exist at build time, where the agent socket is not there; `required=true` and an explicit socket address, set in the packaged configuration, are the two settings that do not depend on the build machine.

The build tests that the auto-configurations run from the code Spring AOT generates. A GraalVM native image is not tested: the starter ships no native-image hints for java-spiffe or gRPC, so expect to add your own.

An address set explicitly is used as is: the starter does not check that the socket exists, so with no agent behind it startup fails after `spiffe.workload-api.init-timeout`. A malformed address fails startup straight away instead of silently turning SPIFFE off.

## Next steps { #next-steps .next-steps }

- [Getting started](getting-started.md)
- [Testing](testing.md): the integration tests against a real SPIRE server and agent.
