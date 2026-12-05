# Spring Boot SPIFFE Starter

[![CI](https://github.com/bnasslahsen/spiffe-spring-boot/actions/workflows/ci.yml/badge.svg)](https://github.com/bnasslahsen/spiffe-spring-boot/actions/workflows/ci.yml)

**Documentation: [bnasslahsen.github.io/spiffe-spring-boot](https://bnasslahsen.github.io/spiffe-spring-boot/)**: [getting started](https://bnasslahsen.github.io/spiffe-spring-boot/getting-started.html), [features](https://bnasslahsen.github.io/spiffe-spring-boot/features.html), [properties](https://bnasslahsen.github.io/spiffe-spring-boot/properties.html), [FAQ](https://bnasslahsen.github.io/spiffe-spring-boot/faq.html).

This starter gives a Spring Boot application a [SPIFFE](https://spiffe.io) workload identity with no
identity code in the application. Add one dependency, deploy next to a SPIFFE node agent, and the app
gets:
- an X.509-SVID that rotates by itself
- mTLS on its server and HTTP clients
- authorization based on the caller's SPIFFE ID
- JWT-SVIDs for outbound calls
- JWT-SVID validation for inbound calls
- actuator health and info

It works with:

| Backend | How the app gets its identity |
|---|---|
| **[SPIRE](https://github.com/spiffe/spire)** agent | Standard SPIFFE Workload API over a unix socket |
| **IDIRA Secure Workload Access** (`swa-agent`) | Standard SPIFFE Workload API over a unix socket |
| **IDIRA SWA, agentless** (no node agent, e.g. shared GKE) | Optional `spiffe-spring-boot-swa-agentless` module: the app exchanges its GCP metadata ID token for SVIDs through swa-server's `IdentityExchange` gRPC |

Requirements: Spring Boot 4.2 and Java 21.

## How it works

![How a Spring Boot application gets its SPIFFE identity from SPIRE or IDIRA SWA through the starter](docs/images/how-it-works.svg)

1. **With a node agent** (SPIRE agent or `swa-agent`):
   - The starter finds the agent's Workload API socket and streams the workload's X.509-SVID and trust bundles from it.
   - It turns them into a rotating `spiffe` SSL bundle for Tomcat, Netty, `RestClient` and `WebClient`.
   - It also serves JWT-SVIDs on demand.
2. **With no agent at all** (IDIRA SWA agentless, e.g. on shared GKE):
   - The optional agentless module presents the pod's Workload Identity token to swa-server's `IdentityExchange` and gets SVIDs back.
   - Everything above it works the same way.

Your code never touches certificates or tokens: it sets `server.ssl.bundle=spiffe` and, if it wants, an allow-list.

## Quick start

```xml
<dependency>
    <groupId>org.spiffe-spring-boot</groupId>
    <artifactId>spiffe-spring-boot-starter</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

```yaml
server:
  ssl:
    bundle: spiffe          # the server presents its SVID and verifies callers against the trust bundle
    client-auth: need
spiffe:
  mtls:
    server:
      allowed-ids: spiffe://example.org/ns/shop/sa/frontend   # who may call us; empty = anyone in the bundle
```

That is the whole integration. The starter finds the agent socket in this order:
1. `spiffe.workload-api.socket`
2. `SPIFFE_ENDPOINT_SOCKET`
3. the first well-known socket path that exists:

| Path | Agent |
|---|---|
| `/tmp/spire-agent/public/api.sock` | SPIRE |
| `/run/spire/sockets/agent.sock` | SPIRE |
| `/run/spire/agent-sockets/api.sock` | SPIRE |
| `/spiffe-workload-api/spire-agent.sock` | SPIRE (CSI driver) |
| `/tmp/swa-agent/public/api.sock` | SWA (Kubernetes) |
| `/run/swa-agent/api.sock` | SWA (VM) |

If no agent is found, nothing is configured and the app starts exactly as it would without the starter.

## What gets configured

| Feature | Activated when | How to use it |
|---|---|---|
| `SpiffeIdentitySource` bean | a Workload API socket is resolvable (or agentless is configured) | inject it: `spiffeId()`, `x509Svid()`, `fetchJwtSvid(aud)`, `addListener(...)` |
| **`spiffe` SSL bundle** | an identity source exists | `server.ssl.bundle=spiffe`, `spring.http.clients.ssl.bundle=spiffe`, `RestClientSsl.fromBundle("spiffe")`, `WebClientSsl.fromBundle("spiffe")` |
| Extra bundles with their own peer allow-list | `spiffe.ssl.bundles.<name>.allowed-ids` | `ssl.fromBundle("<name>")` for a client that must only talk to one service |
| Peer authorization filter (servlet and WebFlux) | web app, plus `spiffe.mtls.server.allowed-ids` set | 401 without an SVID, 403 for a SPIFFE ID that is not allowed |
| `@SpiffePeer` argument | web app | `String hello(@SpiffePeer SpiffeId caller)` |
| `SpiffeIdX509PrincipalExtractor` | Spring Security on the classpath | `http.x509(x -> x.x509PrincipalExtractor(extractor))` |
| `SpiffeAuthorizationManagers` | Spring Security | `.requestMatchers("/admin").access(hasSpiffeId("spiffe://td/ns/ops/*"))` |
| `SpiffeJwtDecoder` (servlet and reactive) | `spiffe.jwt.resource-server.audiences` set | Boot's resource server then accepts bearer JWT-SVIDs, checked against the agent's JWT bundles |
| JWT-SVID client interceptors | always (beans); globally only with `spiffe.jwt.client.auto-apply=true` | `RestClient.builder().requestInterceptor(spiffeJwtClientHttpRequestInterceptor)`; set the audience per call with `.attribute(SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE, "aud")` or per host with `spiffe.jwt.client.audiences.<host>` |
| Health `spiffe` and info `spiffe` | actuator on the classpath | DOWN when the SVID is missing, expired or under `spiffe.health.min-remaining`, which means rotation has stalled |

### Rotation

When the agent pushes a new SVID, the starter re-registers the `spiffe` SSL bundle:
- **Tomcat** reloads its certificate from the bundle's key store snapshot.
- **Reactor Netty** and every HTTP client use live key and trust managers that read the current SVID at each handshake.

Neither needs a restart. The integration tests cover both servers.

### Caveats worth knowing

- **Hostname verification.** SVIDs normally carry no DNS SAN, so this verification is replaced by a SPIFFE ID check:
  - The JDK `HttpClient`, Reactor Netty and `RestClient`/`WebClient` built on them all work, because the starter's `X509ExtendedTrustManager` does the check instead.
  - Apache HttpClient 5 always adds its own hostname verifier. Prefer the JDK or Reactor client factory for SPIFFE calls.
- **Tomcat and peer allow-lists.** Tomcat builds its trust from the bundle's trust store, so the TLS layer accepts any SVID from a trusted trust domain. Per-ID enforcement happens in the peer authorization filter (or in Spring Security). On Netty it happens in both places.
- **Inbound JWT-SVIDs in agentless mode** need `spiffe.swa.agentless.jwt-bundle-url` (the trust domain's JWKS), because no agent streams JWT bundles.

## Configuration reference

| Property | Default | Meaning |
|---|---|---|
| `spiffe.enabled` | `true` | Master switch |
| `spiffe.workload-api.socket` | — | `unix:///path` or `tcp://host:port`; otherwise `SPIFFE_ENDPOINT_SOCKET`, then the known paths |
| `spiffe.workload-api.known-sockets` | SPIRE + SWA paths | Paths probed in order |
| `spiffe.workload-api.init-timeout` | `30s` | How long startup waits for the first SVID before failing with an actionable message |
| `spiffe.workload-api.svid-hint` | — | Pick an SVID by hint when the agent issues several |
| `spiffe.workload-api.max-backoff` | `30s` | Reconnect backoff ceiling when the agent restarts |
| `spiffe.ssl.enabled` | `true` | Register the SSL bundles |
| `spiffe.ssl.bundle-name` | `spiffe` | Name of the default bundle |
| `spiffe.ssl.allowed-ids` | any | Peer allow-list enforced by the default bundle's trust manager |
| `spiffe.ssl.bundles.<name>.allowed-ids` | — | Extra bundles, one allow-list each |
| `spiffe.mtls.server.allowed-ids` | — (off) | Caller allow-list enforced by the web filter |
| `spiffe.mtls.server.exclude-paths` | `/actuator/**,/error` | Paths the filter never blocks |
| `spiffe.jwt.client.default-audience` | — | Audience used when nothing more specific applies |
| `spiffe.jwt.client.audiences.<host>` | — | Audience per target host (or `host:port`) |
| `spiffe.jwt.client.auto-apply` | `false` | Add JWT-SVIDs to every Boot-built RestClient, RestTemplate and WebClient |
| `spiffe.jwt.client.refresh-margin` | `1m` | Renew a cached JWT-SVID this long before expiry (it is also renewed at half-life) |
| `spiffe.jwt.resource-server.audiences` | — | Activates `SpiffeJwtDecoder` |
| `spiffe.jwt.resource-server.allowed-ids` | any | Accepted caller SPIFFE IDs (exact, `prefix/*`, or `spiffe://trust-domain`) |
| `spiffe.health.min-remaining` | `5m` | Health goes DOWN below this remaining SVID lifetime |

ID patterns accept three forms everywhere:
- an exact ID: `spiffe://td/ns/a/sa/b`
- a path prefix: `spiffe://td/ns/a/*`
- a whole trust domain: `spiffe://td`

## IDIRA SWA agentless mode

Use this mode where no node agent can run (a shared GKE cluster). Add the module:

```xml
<dependency>
    <groupId>org.spiffe-spring-boot</groupId>
    <artifactId>spiffe-spring-boot-swa-agentless</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

```yaml
spiffe:
  swa:
    agentless:
      server-address: swa-server.my-namespace.svc.cluster.local:8443
      trust-domain: swa-java.demo
      ca-bundle-url: https://<secrets-manager-api-url>/swa/trust-domains/swa-java.demo/.well-known/ca-bundles
      jwt-bundle-url: https://<secrets-manager-api-url>/swa/trust-domains/swa-java.demo/.well-known/jwks   # optional
```

How it works:
1. At startup the app presents its GKE Workload Identity token (from the metadata server) to swa-server's `Exchange` RPC.
2. It receives an X.509-SVID for a locally generated key.
3. It renews that SVID at half-life (`renew-ratio`).
4. It mints JWT-SVIDs over mTLS with `FetchJWTSVID`, without presenting the platform token again.

Configured agentless mode takes precedence over any Workload API socket. Everything in the table above works the same way on top of it.

The IdentityExchange client is vendored from
[`swa-spiffe-java`](https://github.com/bnasslahsen/swa-spiffe-java) (commit `10917b1`) with only its Java packages renamed.

| Property | Default | Meaning |
|---|---|---|
| `spiffe.swa.agentless.server-address` | — | swa-server `host:port`; setting it turns agentless mode on |
| `spiffe.swa.agentless.trust-domain` | — | Required |
| `spiffe.swa.agentless.ca-bundle-url` / `ca-bundle-path` | — | Trust-domain CA (the URL may serve JSON or `?format=pem`) |
| `spiffe.swa.agentless.server-spiffe-id` | `spiffe://<td>/server` | The identity swa-server must present |
| `spiffe.swa.agentless.credential-audience` | `urn:panw:swa` | Audience of the platform token |
| `spiffe.swa.agentless.metadata-base-url` | GCE metadata server | Override it for tests |
| `spiffe.swa.agentless.renew-ratio` | `0.5` | Fraction of the SVID lifetime after which it is re-exchanged |
| `spiffe.swa.agentless.jwt-bundle-url` | — | JWKS used to validate inbound JWT-SVIDs |
| `spiffe.swa.agentless.timeout` | `30s` | RPC and HTTP timeout |

## Modules

![The modules: starter, autoconfigure, optional SWA agentless, and core](docs/images/modules.svg)

| Module | Purpose |
|---|---|
| `spiffe-spring-boot-core` | Spring-free code:<br>- a Workload API client built on `grpc-netty-shaded` (epoll on Linux, NIO unix sockets elsewhere, no extra native jars)<br>- the identity source<br>- rotating key and trust managers<br>- the JWT-SVID cache and validator |
| `spiffe-spring-boot-autoconfigure` | All auto-configuration. Every integration is optional and conditional on its classpath |
| `spiffe-spring-boot-starter` | The dependency an application adds |
| `spiffe-spring-boot-swa-agentless` | Optional IDIRA SWA agentless identity source |
| `spiffe-spring-boot-bom` | Bill of materials that keeps every module on one version |

To pull several modules without repeating the version, import the BOM:

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>org.spiffe-spring-boot</groupId>
            <artifactId>spiffe-spring-boot-bom</artifactId>
            <version>0.1.0-SNAPSHOT</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>
```

The Workload API protocol is vendored from the SPIFFE specification (`spiffe/workload.proto`), so the
client depends only on java-spiffe-core's model and validation types and never on its platform-specific
transport artifacts.

## Building and testing

```sh
./mvnw verify
```

No test needs live infrastructure:
- A fake Workload API serves real unix sockets and in-process channels, enforces the `workload.spiffe.io` header, and pushes rotations.
- A throwaway SPIFFE PKI and a JWT minter supply certificates and tokens.
- A fake swa-server stands in for SWA in agentless tests.
- Real Tomcat and Reactor Netty servers are started with `server.ssl.bundle=spiffe` and rotated while running.

## Sample and end-to-end tests

The demo workload and the end-to-end scripts are in
[`spiffe-spring-boot-sample`](https://github.com/bnasslahsen/spiffe-spring-boot-sample). They deploy the sample to real infrastructure and check the following:
- `/whoami` returns an identity from the expected trust domain
- an mTLS call is accepted, and the callee sees the caller's SPIFFE ID
- a JWT-SVID call is accepted, and the callee sees `sub` set to the caller's ID
- a caller that is not allowed gets a 403
- a cross-trust-domain call fails the handshake
- the served certificate rotates with no restart

The scripts target three deployments:
- SPIRE on a k3s VM
- IDIRA SWA (`swa-agent`) on the same VM
- SWA agentless on GKE


## License

The logos in the diagrams (Spring Boot, SPIFFE, SPIRE, IDIRA, Google Cloud) are trademarks of their respective owners and are used only to identify those projects and products.

Apache License 2.0.
