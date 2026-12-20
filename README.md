# Spring Boot SPIFFE Starter

[![CI](https://github.com/bnasslahsen/spiffe-spring-boot/actions/workflows/ci.yml/badge.svg)](https://github.com/bnasslahsen/spiffe-spring-boot/actions/workflows/ci.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=bnasslahsen_spiffe-spring-boot&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=bnasslahsen_spiffe-spring-boot)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=bnasslahsen_spiffe-spring-boot&metric=coverage)](https://sonarcloud.io/summary/new_code?id=bnasslahsen_spiffe-spring-boot)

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

The identity always comes from a SPIFFE Workload API, such as a **[SPIRE](https://github.com/spiffe/spire)** agent's, over a unix socket (or TCP).
Any SPIFFE Workload API implementation works.

Requirements: Spring Boot 4.0, 4.1 or 4.2 and Java 17 or later (the project itself is built with Java 25 against Spring Boot 4.2; CI runs every test on the first and latest release of 4.0 and 4.1 as well). On Spring Boot 4.0, which does not manage gRPC versions, import `io.grpc:grpc-bom` in your `dependencyManagement` so that all gRPC modules share one version. Prefer Spring Boot 4.0.9, 4.1.2 or later: on earlier 4.0 and 4.1 releases, an embedded Tomcat loses the SPIFFE SSL context on every rotation until the starter puts it back, a short window in which the allow-list is not applied at the handshake.

## How it works

![How a Spring Boot application gets its SPIFFE identity from a SPIFFE Workload API such as SPIRE through the starter](site/src/docs/asciidoc/img/how-it-works.svg)

- The starter finds the agent's Workload API socket (for example a SPIRE agent's) and streams the workload's X.509-SVID and trust bundles from it.
- It turns them into a rotating `spiffe` SSL bundle for Tomcat, Jetty, Reactor Netty, `RestClient` and `WebClient`.
- It also serves JWT-SVIDs on demand.

Your code never touches certificates or tokens: it sets `server.ssl.bundle=spiffe` and, if it wants, an allow-list.

## Quick start

```xml
<dependency>
    <groupId>io.github.bnasslahsen</groupId>
    <artifactId>spiffe-spring-boot-starter</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

There is no release yet. Snapshots of `main` are published to the Maven Central snapshot repository, which a build has to add:

```xml
<repositories>
    <repository>
        <id>central-snapshots</id>
        <url>https://central.sonatype.com/repository/maven-snapshots/</url>
        <releases><enabled>false</enabled></releases>
        <snapshots><enabled>true</enabled></snapshots>
    </repository>
</repositories>
```

```yaml
server:
  ssl:
    bundle: spiffe          # the server presents its SVID and verifies callers against the trust bundle
    client-auth: need
```

That is the whole integration. To accept only some callers, add an allow-list later
([authorizing callers](https://bnasslahsen.github.io/spiffe-spring-boot/features.html#peer-authorization)). The starter finds the agent socket in this order:
1. `spiffe.workload-api.socket`
2. `SPIFFE_ENDPOINT_SOCKET`
3. the first well-known socket path that exists:

| Path | Agent |
|---|---|
| `/tmp/spire-agent/public/api.sock` | SPIRE |
| `/run/spire/sockets/agent.sock` | SPIRE |
| `/run/spire/agent-sockets/api.sock` | SPIRE |
| `/spiffe-workload-api/spire-agent.sock` | SPIRE (CSI driver) |

If no agent is found, nothing is configured and the app starts exactly as it would without the starter, with two exceptions:
- `spiffe.workload-api.required=true` makes the agent mandatory: startup waits for the socket and fails without it. Use it in production, and always with Spring AOT or a native image, where the decision would otherwise be taken at build time. Spring AOT is tested; a GraalVM native image is not, and the starter ships no native-image hints.
- If an allow-list, a rule or a JWT audience is configured (`spiffe.mtls.server.allowed-ids`, `spiffe.mtls.server.rules`, `spiffe.ssl.allowed-ids`, `spiffe.ssl.bundles.<name>.allowed-ids`, `spiffe.jwt.resource-server.audiences`), or the application defines a `SpiffeAuthorizationPolicy` bean, and no socket is configured or found, startup fails rather than leave it unenforced. Set `spiffe.workload-api.required=false` to start without SPIFFE anyway, for example on a developer machine.

## What gets configured

| Feature | Activated when | How to use it |
|---|---|---|
| `SpiffeIdentitySource` bean | a Workload API socket is resolvable and the application defines no `SpiffeIdentitySource` bean of its own | inject it: `spiffeId()`, `x509Svid()`, `fetchJwtSvid(aud)`, `addListener(...)` |
| **`spiffe` SSL bundle** | an identity source exists | `server.ssl.bundle=spiffe`, `spring.http.clients.ssl.bundle=spiffe`, `RestClientSsl.fromBundle("spiffe")`, `WebClientSsl.fromBundle("spiffe")` |
| Extra bundles with their own peer allow-list | `spiffe.ssl.bundles.<name>.allowed-ids` | `ssl.fromBundle("<name>")` for a client that must only talk to one service |
| Peer authorization filter (servlet and WebFlux) | web app; enforces once `spiffe.mtls.server.allowed-ids` is set | 401 without an SVID, 403 for a SPIFFE ID that is not allowed; always records the caller for `@SpiffePeer` |
| Rules per path, or your own policy | `spiffe.mtls.server.rules[n]` (paths, methods, allowed-ids), or a `SpiffeAuthorizationPolicy` bean | A list per path and method ahead of the general one; or decisions from your own code. The lists follow the configuration properties when they are bound again, with no restart |
| `@SpiffePeer` argument | web app | `String hello(@SpiffePeer SpiffeId caller)` |
| `SpiffeHttpConfigurer` | Spring Security on the classpath | `http.with(spiffe(), withDefaults())`: mTLS callers are authenticated by SPIFFE ID in that filter chain, next to an existing form, basic or OAuth2 login. WebFlux: `http.x509(SpiffeServerHttpSecurity.spiffeX509())` |
| `spiffeAuthz` bean | Spring Security | `@PreAuthorize("@spiffeAuthz.hasId(authentication, 'spiffe://td/ns/ops/*')")` |
| `SpiffeIdX509PrincipalExtractor` | Spring Security on the classpath | `http.x509(x -> x.x509PrincipalExtractor(extractor))` |
| `SpiffeAuthorizationManagers` | Spring Security | `.requestMatchers("/admin").access(hasSpiffeId("spiffe://td/ns/ops/*"))` |
| `SpiffeJwtDecoder` (servlet) and a `ReactiveJwtDecoder` (WebFlux) | `spiffe.jwt.resource-server.audiences` set | Boot's resource server then accepts bearer JWT-SVIDs, checked against the agent's JWT bundles |
| A `@Primary` routing `JwtDecoder` (or `ReactiveJwtDecoder`) | as above, and the application has one other `JwtDecoder`: its own, or Spring Boot's from `spring.security.oauth2.resourceserver.jwt.*` | That decoder is kept for user tokens; tokens whose `sub` is a SPIFFE ID are validated as JWT-SVIDs. No fallback between the two |
| JWT-SVID client interceptors | always (beans); globally only with `spiffe.jwt.client.auto-apply=true` | `RestClient.builder().requestInterceptor(spiffeJwtClientHttpRequestInterceptor)`; set the audience per call with `.attribute(SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE, "aud")` or per host with `spiffe.jwt.client.audiences.<host>` |
| Health `spiffe` and info `spiffe` | actuator on the classpath | DOWN when the SVID is missing, expired or has under a fifth of its lifetime left (`spiffe.health.min-remaining-ratio`), which means rotation has stalled |
| Metrics | Micrometer on the classpath | `spiffe.x509.svid.remaining` (seconds), `spiffe.x509.svid.rotations`, `spiffe.source.errors`, `spiffe.jwt.svid.fetch`, `spiffe.peer.denied` |
| `SpiffeSvidRotatedEvent` | always | `@EventListener void onRotation(SpiffeSvidRotatedEvent event)` runs after each X.509 SVID rotation |
| `SpiffePeerDenialListener` | a bean of that type | Called for each request the peer filter refuses, or audit mode lets through, for audit records or alerts |
| Startup failure analysis | always | A missing agent, an init timeout or an unregistered `spiffe` bundle is reported with what to check, not as a stack trace |

### Rotation

When the agent pushes a new SVID, the starter re-registers the `spiffe` SSL bundle:
**Tomcat**, **Jetty**, **Reactor Netty** and every HTTP client use live key and trust managers that read the current SVID at each
handshake, so nothing needs a restart. The integration tests rotate both servers.

### Caveats worth knowing

- **Hostname verification.** SVIDs normally carry no DNS SAN, so this verification is replaced by a SPIFFE ID check:
  - The JDK `HttpClient`, Reactor Netty and `RestClient`/`WebClient` built on them all work, because the starter's `X509ExtendedTrustManager` does the check instead.
  - Apache HttpClient 5 adds its own hostname verifier after the handshake. The starter removes it for clients built on a SPIFFE bundle (`RestClient`, `RestTemplate` and `WebClient` through Spring Boot's client builders); other bundles keep it. A client you build by hand with HttpClient's own API still needs `NoopHostnameVerifier`.
- **Two allow-lists, two layers.** `spiffe.ssl.allowed-ids` is enforced during the TLS handshake, on Tomcat, Jetty and Reactor Netty alike, so a caller that is not on it never reaches the application. `spiffe.mtls.server.allowed-ids` is enforced per request by the peer authorization filter, which also honours `spiffe.mtls.server.exclude-paths`.
- **Resumed TLS sessions are checked again.** Tomcat, Jetty, Reactor Netty and the clients that take the bundle's SSL context (the JDK `HttpClient`, Apache HttpClient 5, Jetty) use java-spiffe's `SpiffeSslContextFactory`, which validates the peer again when a session is resumed: a caller whose SVID expired or that left `spiffe.ssl.allowed-ids` is refused. The Reactor Netty client, `WebClient`'s default, builds its own context from the managers and does not check the server again on a resumed session.

## Configuration reference

| Property | Default | Meaning |
|---|---|---|
| `spiffe.enabled` | `true` | Master switch |
| `spiffe.workload-api.socket` | — | `unix:///path` or `tcp://ip:port`; otherwise `SPIFFE_ENDPOINT_SOCKET`, then the known paths |
| `spiffe.workload-api.known-sockets` | the paths listed above | Paths probed in order |
| `spiffe.workload-api.required` | — | `true`: fail startup without an agent. `false`: always start. Unset: fail only when an allow-list, a rule or a JWT audience is configured |
| `spiffe.workload-api.init-timeout` | `30s` | How long startup waits for the first SVID (when required, socket wait included) before failing with an actionable message |
| `spiffe.workload-api.svid-hint` | — | Pick an SVID by hint when the agent issues several |
| `spiffe.workload-api.max-backoff` | `30s` | Reconnect backoff ceiling when the agent restarts |
| `spiffe.ssl.enabled` | `true` | Register the SSL bundles |
| `spiffe.ssl.bundle-name` | `spiffe` | Name of the default bundle |
| `spiffe.ssl.allowed-ids` | the workload's trust domain | Peer allow-list enforced by the default bundle's trust manager; `*` accepts federated trust domains too |
| `spiffe.ssl.bundles.<name>.allowed-ids` | the workload's trust domain | Extra bundles, one allow-list each |
| `spiffe.mtls.server.allowed-ids` | — (off) | Caller allow-list enforced by the web filter |
| `spiffe.mtls.server.mode` | `enforce` | `audit` lets through what the allow-list would refuse and logs it, once a minute per caller, to try an allow-list before enforcing it |
| `spiffe.mtls.server.rules[n].paths`, `.methods`, `.allowed-ids` | — | Caller allow-list per path and method, tried in order before `allowed-ids` |
| `spiffe.mtls.server.exclude-paths` | `<Actuator base path>/**,<error path>` | Paths the filter never blocks. The default follows `management.endpoints.web.base-path` (`/actuator`) and `server.error.path` (`/error`) |
| `spiffe.jwt.client.default-audience` | — | Audience used when nothing more specific applies; startup fails if it is set with `auto-apply` |
| `spiffe.jwt.client.audiences.<host>` | — | Audience per target host (or `host:port`) |
| `spiffe.jwt.client.auto-apply` | `false` | Add JWT-SVIDs to every Boot-built RestClient, RestTemplate and WebClient, for the hosts in `spiffe.jwt.client.audiences` |
| `spiffe.jwt.client.refresh-margin` | `1m` | Renew a cached JWT-SVID this long before expiry (it is also renewed at half-life, in the background) |
| `spiffe.jwt.client.cache-size` | `256` | How many audience sets keep a cached JWT-SVID; the least recently used is evicted |
| `spiffe.jwt.resource-server.audiences` | — | Activates `SpiffeJwtDecoder` |
| `spiffe.jwt.resource-server.allowed-ids` | the workload's trust domain | Accepted caller SPIFFE IDs (exact, `prefix/*`, `spiffe://trust-domain`, or `*`) |
| `spiffe.jwt.resource-server.coexist` | `true` | Keep the application's other `JwtDecoder` for tokens that are not JWT-SVIDs. `false` accepts JWT-SVIDs only |
| `spiffe.health.min-remaining-ratio` | `0.2` | Health goes DOWN when less than this share of the SVID's lifetime is left |
| `spiffe.health.min-remaining` | — | A fixed threshold instead of the ratio |

ID patterns accept four forms everywhere:
- an exact ID: `spiffe://td/ns/a/sa/b`
- a path prefix: `spiffe://td/ns/a/*`
- a whole trust domain: `spiffe://td`
- any ID from a trusted bundle, federated trust domains included: `*`

## Modules

![The modules: starter and core](site/src/docs/asciidoc/img/modules.svg)

| Module | Purpose | Depends on |
|---|---|---|
| `spiffe-spring-boot-starter` | The dependency an application adds: all the auto-configuration. Every integration is optional and conditional on its classpath | `spiffe-spring-boot-core`, `spring-boot-starter`; optional: Spring MVC, WebFlux, Tomcat, Jetty, Reactor Netty, `RestClient`, `WebClient`, Spring Security (web, OAuth2 JOSE), health and actuator |
| `spiffe-spring-boot-core` | Spring-free code:<br>- the identity source, on java-spiffe's Workload API client<br>- its transport on `grpc-netty-shaded` (epoll on Linux, NIO unix sockets elsewhere, no extra native jars)<br>- java-spiffe's key and trust managers, wired to the live identity<br>- the JWT-SVID cache and validator | `java-spiffe-core`, `java-spiffe-provider`, `grpc-netty-shaded`, `grpc-api` |
| `spiffe-spring-boot-test` | Test support, for the `test` scope only: `spiffe.test.identity=spiffe://example.org/app` gives the application a self-signed identity, so tests and local runs need no agent. Also a test PKI and a JWT-SVID minter | `spiffe-spring-boot-core`, Bouncy Castle, `nimbus-jose-jwt` |

The starter depends on the core, and the core never depends on Spring.

The core talks to the Workload API through java-spiffe-core's own client. It plugs in a transport built on
`grpc-netty-shaded` (java-spiffe's `GrpcChannelProvider` service), so java-spiffe's platform-specific `grpc-netty-*`
artifacts are not needed.

## Building and testing

```sh
./mvnw verify
./mvnw verify -Pcoverage   # also writes the aggregate JaCoCo report to spiffe-spring-boot-starter/target/site/jacoco-aggregate
./mvnw verify -Pspire      # also runs the SPIRE integration tests (Linux with Docker; skipped elsewhere)
```

`-Pspire` runs the starter's `*IT` classes against a real SPIRE server and agent started with Testcontainers. The
agent attests the test JVM by its Unix user, and the tests cover mTLS on Tomcat and Reactor Netty, allow-lists,
JWT-SVIDs, rotation and an agent restart. CI runs them on every push and pull request.

CI analyses every push to `main` and every pull request on [SonarCloud](https://sonarcloud.io/summary/new_code?id=bnasslahsen_spiffe-spring-boot).

No test needs live infrastructure:
- A fake Workload API serves real unix sockets, enforces the `workload.spiffe.io` header, and pushes rotations.
- A throwaway SPIFFE PKI and a JWT minter supply certificates and tokens.
- Real Tomcat, Jetty and Reactor Netty servers are started with `server.ssl.bundle=spiffe` and rotated while running.

## Sample and end-to-end tests

The demo workload and the end-to-end scripts are in
[`spiffe-spring-boot-sample`](https://github.com/bnasslahsen/spiffe-spring-boot-sample). They start a SPIRE server, a SPIRE agent and three sample applications, on Docker Compose or on a local Kubernetes (kind) cluster with the SPIFFE CSI driver, and check the following:
- each application gets its own SPIFFE ID from the agent
- a call with no client SVID gets a 401
- an mTLS call is accepted, and the callee sees the caller's SPIFFE ID
- a caller that is not allowed gets a 403
- a JWT-SVID call is accepted, and one for another audience gets a 401
- a rule per path admits a caller that the general list refuses, and refuses one it admits
- with `http.with(spiffe())`, Spring Security authorizes on the caller's SPIFFE ID
- audit mode lets a call through and logs that it would refuse it
- the `spiffe.peer.denied` meter counts refusals
- the served certificate rotates with no restart

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). Please do not open a public issue for it.

## License

The logos in the diagrams (Spring Boot, SPIFFE, SPIRE) are trademarks of their respective owners and are used only to identify those projects and products.

Apache License 2.0.
