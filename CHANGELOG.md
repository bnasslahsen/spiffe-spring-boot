# Changelog

## [Unreleased]

### Added
- A test that processes the auto-configurations with Spring AOT, compiles the generated code and starts a context from
  it. GraalVM native images remain untested; the docs now say so.
- FAQ: which Spring Boot integrations beyond HTTP (Kafka, RabbitMQ, MongoDB, Cassandra, Elasticsearch, Redis,
  Couchbase) can take the `spiffe` bundle, what each reads from it, and whether it follows rotation. A test checks
  that an SSL context and a key manager taken before a rotation present the new SVID.
- `SECURITY.md`: how to report a vulnerability privately.
- CI runs every test against the first and the latest release of Spring Boot 4.0 and 4.1, in addition to 4.2. A
  `boot-4.0` Maven profile supplies the gRPC versions that Spring Boot 4.0 does not manage.
- `spiffe.workload-api.required`. With `true`, the identity source is created on the property alone, startup waits for
  the agent socket to appear, and fails without it; `spiffe.workload-api.init-timeout` covers the socket wait and the
  first SVID together. The decision no longer
  depends on the file system, so it also holds under Spring AOT and in native images, where conditions are evaluated
  at build time.
- `spiffe-spring-boot-test`, a published test-support module. With it on the test classpath,
  `spiffe.test.identity=spiffe://example.org/app` gives the application a self-signed identity, so its tests and local
  runs need no SPIRE agent. It also holds `TestPki`, `TestIdentitySource` and `JwtMinter`; the fake Workload API
  server it carries for the project's own tests is internal, not API.
- `SpiffeIdentitySource.cachedJwtSvid(audience, ...)`: the cached JWT-SVID, if any, without calling the backend.
- `spiffe.mtls.server.mode=audit`: the peer authorization filter lets through each request that
  `spiffe.mtls.server.allowed-ids` would refuse and logs it at WARN (method, path, would-be status and reason), at
  most once a minute per caller. It
  lets a running fleet try an allow-list before enforcing it. The default, `enforce`, is unchanged.
- `SpiffeHttpConfigurer`: `http.with(spiffe(), Customizer.withDefaults())` authenticates mTLS callers by SPIFFE ID in
  one filter chain, without adding a `UserDetailsService` bean, so it can sit next to an existing login.
  `SpiffeServerHttpSecurity.spiffeX509()` is the WebFlux counterpart.
- The `spiffeAuthz` bean (`SpiffeAuthorization`) for method security:
  `@PreAuthorize("@spiffeAuthz.hasId(authentication, 'spiffe://example.org/ns/ops/*')")`.
- Rules per path for inbound mTLS: `spiffe.mtls.server.rules[n]` with `paths`, optional `methods` and `allowed-ids`,
  tried in order before `spiffe.mtls.server.allowed-ids`. Paths are matched as Spring MVC and WebFlux match them, and
  a path that could be read in two ways is refused while rules are in place.
- `SpiffeAuthorizationPolicy`: the decision the peer filters ask for. An application bean of that type replaces the
  lists and rules, for example to ask a policy engine.
- The allow-lists follow their configuration properties when these are bound again (for example by Spring Cloud's
  refresh), with no restart: the mTLS list and rules, and the SSL bundles' `allowed-ids`. An invalid new list is
  ignored with a warning. New in the core: `SpiffeIdMatcher.refreshing(...)`.
- SonarCloud analysis in CI, with JaCoCo coverage aggregated across modules (`./mvnw verify -Pcoverage`).
- Integration tests against a real SPIRE server and agent (`./mvnw verify -Pspire`, Linux with Docker), run in CI on
  every push and pull request: identity and bundles, mTLS on Tomcat and Reactor Netty, allow-lists, JWT-SVIDs,
  rotation and an agent restart.
- Micrometer meters, registered when Micrometer is on the classpath: `spiffe.x509.svid.remaining`,
  `spiffe.x509.svid.rotations`, `spiffe.source.errors`, `spiffe.jwt.svid.fetch` and `spiffe.peer.denied`.
  `management.metrics.enable.spiffe=false` turns them off.
- `SpiffeSvidRotatedEvent`, a Spring application event published after each X.509 SVID rotation (not for the first SVID).
- `SpiffePeerDenialListener`: beans of this type are told about each request the peer filters refuse, or that audit
  mode lets through (`SpiffePeerDenial.enforced()` is then `false`). `SpiffePeerDenial.reason()` is what the
  authorization policy answered, which the audit-mode log line shows too.
- Failure analyzers: a startup that fails for lack of a SPIFFE identity, or because the `spiffe` SSL bundle was not
  registered, now prints a description and an action.
- `SpiffeIdentityListener.onSourceError` and `onJwtSvidFetch`, both no-ops by default, and
  `AbstractSpiffeIdentitySource.publishError`.

### Changed
- **An empty `spiffe.ssl.allowed-ids`, `spiffe.ssl.bundles.<name>.allowed-ids` or
  `spiffe.jwt.resource-server.allowed-ids` accepts the workload's own trust domain only.** Before, it accepted any SPIFFE
  ID that chained to a trusted bundle, so a federated trust domain was accepted without being named. java-spiffe makes
  accepting any ID an explicit choice; here it is the new pattern `*`, which every `allowed-ids` property accepts. The
  mTLS filter's `spiffe.mtls.server.allowed-ids`, which runs after the TLS check, still enforces nothing when empty.
- **The types an application uses moved out of the `autoconfigure` packages**, which now hold only the
  auto-configurations, their conditions and `SpiffeProperties`. Only imports change: replace
  `io.spiffe.springboot.autoconfigure.` by `io.spiffe.springboot.` for these types. Bean names and properties are the same.
  The values of `SpiffePeers.ATTRIBUTE` and `SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE` follow the class names, so
  code that wrote those attribute names as literal strings must use the constants.
  - `io.spiffe.springboot.web`: `SpiffePeer`, `SpiffePeers`, `SpiffeAuthorizationPolicy`,
    `SpiffeRuleAuthorizationPolicy`, `SpiffePeerDenialListener`, `SpiffePeerDenial`, `SpiffePeerAuthorizationFilter`,
    `SpiffePeerWebFilter`, `SpiffePeerArgumentResolver`, `SpiffePeerReactiveArgumentResolver`.
  - `io.spiffe.springboot.security`: `SpiffeHttpConfigurer`, `SpiffeServerHttpSecurity`, `SpiffeAuthorizationManagers`,
    `SpiffeAuthorization`, `SpiffeIdX509PrincipalExtractor`.
  - `io.spiffe.springboot.jwt`: `SpiffeJwtDecoder`, `SpiffeJwtAudienceResolver`,
    `SpiffeJwtClientHttpRequestInterceptor`, `SpiffeJwtExchangeFilterFunction`.
  - `io.spiffe.springboot.ssl`: `SpiffeSslBundle`, `SpiffeSslBundleRegistrar`.
  - `io.spiffe.springboot.actuate`: `SpiffeHealthIndicator`, `SpiffeInfoContributor`.
  - `io.spiffe.springboot.observe`: `SpiffeSvidRotatedEvent`.
- **JWT-SVIDs no longer displace an identity provider.** With `spiffe.jwt.resource-server.audiences` set, the starter
  used to register its decoder ahead of Spring Boot's, so a decoder built from
  `spring.security.oauth2.resourceserver.jwt.*` silently disappeared and user tokens stopped working; and when the
  application defined its own `JwtDecoder`, JWT-SVIDs were silently not validated at all. In both cases the existing
  decoder is now kept and a `@Primary` routing decoder sends tokens whose `sub` is a SPIFFE ID to the SPIFFE decoder
  and every other token to the existing one, with no fallback between them. Workloads with a valid JWT-SVID then pass
  `authenticated()` rules written for users: a rule meant for users only must now say so.
  `spiffe.jwt.resource-server.coexist=false` restores the previous behaviour. Applications whose only decoder is the
  SPIFFE one are not affected.
- The starter's classes log through Spring's logging facade, so their log levels follow `logging.level.*`
  whatever the logging system. The Spring-free core still uses `java.util.logging`, as java-spiffe does.
- The `spiffe` health indicator's default threshold is now relative: DOWN when less than a fifth of the SVID's lifetime
  is left (`spiffe.health.min-remaining-ratio`, `0.2`). The fixed 5-minute default reported short-lived SVIDs as DOWN
  for most of their life. `spiffe.health.min-remaining` still sets a fixed threshold, and is unset by default.
- The default `spiffe.mtls.server.exclude-paths` follows `management.endpoints.web.base-path` instead of always being
  `/actuator/**`, and the error page follows `server.error.path` instead of always being `/error`. An Actuator
  base path of `/` excludes only the error page.
- Startup now fails when an allow-list or a JWT audience is configured (`spiffe.mtls.server.allowed-ids`,
  `spiffe.ssl.allowed-ids`, `spiffe.jwt.resource-server.audiences`) but no identity source exists, which can only
  happen when no socket is configured and none is found at a known path. Before, every SPIFFE integration switched off
  silently and the setting restricted nobody. Set
  `spiffe.workload-api.required=false` to start without SPIFFE anyway.
- The manager factories use java-spiffe's provider name and algorithm (`Spiffe`, from `SpiffeProviderConstants`)
  instead of their own (`spiffe`).
- The JWT-SVID cache no longer makes callers wait at half-life. A token past half-life but outside
  `spiffe.jwt.client.refresh-margin` is served while one renewal runs in the background; callers only wait when there
  is no usable token. Before, the fetch ran inside `ConcurrentHashMap.compute`, so at half-life every caller for that
  audience, and callers for other audiences in the same hash bin, waited for the Workload API (up to 10 seconds).
- The JWT-SVID cache is bounded: `spiffe.jwt.client.cache-size` (256) audience sets, least recently used evicted. It
  used to keep one entry per audience ever requested.
- The `WebClient` filter uses a cached JWT-SVID without switching threads, and only goes to the bounded-elastic
  scheduler on a cache miss.
- Java 17 is now the minimum, the same baseline as Spring Boot 4.2 (was Java 21). The project itself is built with Java 25,
  and CI runs every test on Java 17 too.
- The default `spiffe.workload-api.known-sockets` now lists SPIRE's socket paths only; for any other agent set
  `SPIFFE_ENDPOINT_SOCKET` or `spiffe.workload-api.socket`.
- Leaner dependencies: the unused optional `spring-boot-servlet`, `jakarta.servlet-api`, `spring-security-config` and
  `spring-security-oauth2-resource-server` dependencies are gone. Generated gRPC code no longer needs `javax.annotation-api`.
- Maven groupId is now `io.github.bnasslahsen` (was `org.spiffe-spring-boot`); artifact IDs are unchanged.
- Java packages moved from `org.spiffespringboot.*` to `io.spiffe.springboot.*`.
- `SpiffeIdentityException` moved to `io.spiffe.springboot.core.exception`.
- Implementation helpers moved to `io.spiffe.springboot.core.workloadapi.internal`. They are not public API and may
  change without notice.
- Code style aligned with [java-spiffe](https://github.com/spiffe/java-spiffe).
- Upgraded java-spiffe 0.8.17 → 0.10.1; its versions now come from java-spiffe's BOM. The Workload API watches no longer
  need the starter's own restart on a server-sent `CANCELLED`, which java-spiffe now retries.

### Removed
- The `test-jar` of `spiffe-spring-boot-core`: its classes are now in `spiffe-spring-boot-test`, under the same package
  (`io.spiffe.springboot.test`). Replace the `test-jar` dependency, and the Bouncy Castle one that went with it, by
  `spiffe-spring-boot-test`.
- The `spiffe-spring-boot-bom` module: applications add only the starter, which already brings every module at one version.
- The `spiffe-spring-boot-autoconfigure` module: its code now lives in `spiffe-spring-boot-starter`, which depends on the
  Spring-free `spiffe-spring-boot-core`.

### Fixed
- JWT-SVIDs are now fetched for the SPIFFE ID of the X.509 SVID the source uses. When the agent issues several
  identities, `spiffe.workload-api.svid-hint` chose the X.509 SVID only, and a JWT-SVID could carry another of the
  workload's SPIFFE IDs. Found by the new SPIRE integration tests.
- An application-defined `SpiffeAuthorizationPolicy` bean now also fails startup when no identity source exists, as
  the allow-lists do. Before, the application started with no peer filter, so the policy refused nobody.
- `spiffe.jwt.client.default-audience` together with `spiffe.jwt.client.auto-apply=true` now fails startup. Every
  client Spring Boot builds then sent a JWT-SVID, a bearer token, to every host it called, third parties and plain HTTP
  included. With `auto-apply`, name the hosts in `spiffe.jwt.client.audiences`. A default audience alone, for clients
  that add the interceptor themselves, still works.
- `spiffe.mtls.server.rules` and `spiffe.ssl.bundles.<name>.allowed-ids` now also fail startup when no identity source
  exists, as the other allow-lists do. Before, an application with only these settings and no agent socket started
  with every SPIFFE integration off, so the rules and the bundle's list restricted nobody.
- `SpiffeAuthorizationManagers` and `spiffeAuthz` authorize on a SPIFFE ID only when the credentials prove it: a client
  certificate that carries that ID, or a JWT-SVID the starter validated. Before, any authenticated login whose name
  parsed as a SPIFFE ID passed, for example a form user or an identity provider's token named `spiffe://...`.
- Documentation: the starter's snapshots are on the Maven Central snapshot repository, so Getting started, the FAQ and
  the README now show that repository in place of a build from source; the README no longer says the end-to-end scripts
  need a k3s VM (they run on Docker Compose).
- On Spring Boot 4.0.0 to 4.0.8 and 4.1.0 to 4.1.1, an embedded Tomcat stopped enforcing `spiffe.ssl.allowed-ids` at the
  handshake, and stopped validating resumed TLS sessions, after the first SVID rotation: those Spring Boot releases
  replace Tomcat's TLS host configuration on every bundle update, which dropped the SPIFFE SSL context. The starter now
  puts it back after each update. Spring Boot 4.0.9, 4.1.2 and later were not affected.
- `RestClient`, `RestTemplate` and `WebClient` on Apache HttpClient 5 can now call SPIFFE peers. HttpClient runs its
  own hostname verifier after the handshake, which no SVID passes, so every call failed with "Certificate subject
  doesn't contain a common name and does not have alternative names". The starter now builds the client's TLS strategy
  without that verifier when the bundle is a SPIFFE one; other bundles keep it.
- An embedded Jetty server on the `spiffe` bundle now works. Spring Boot configures Jetty from a bundle's stores and
  never reloads them, so Jetty did not enforce `spiffe.ssl.allowed-ids`, kept serving its first certificate after a
  rotation, did not validate the peer on a resumed TLS session, and answered `400` to every request because an SVID
  has no DNS name for Jetty's host check. The starter now gives Jetty the bundle's SSL context and switches that host
  check off for SPIFFE connectors. Jetty serves the `spiffe` bundle over HTTP/1.1 only: startup fails with a clear
  message when `server.http2.enabled` or `server.ssl.server-name-bundles` is set, since ALPN fails on java-spiffe's
  context and the server-name bundles would be replaced.
- Tomcat and Reactor Netty servers, and the clients that take the bundle's SSL context (the JDK `HttpClient`, Apache
  HttpClient 5, Jetty), now validate the peer again when a TLS session is resumed, through java-spiffe 0.10.0's
  `SpiffeSslContextFactory` ([GHSA-w53v-q5q4-h4hc](https://github.com/spiffe/java-spiffe/security/advisories/GHSA-w53v-q5q4-h4hc)).
  Java's TLS stack skips the trust manager on a resumed session, so a peer that passed once could keep reconnecting
  after its SVID expired, its authority was removed or it left `spiffe.ssl.allowed-ids`. The Reactor Netty client
  (`WebClient`'s default) still builds its context from the managers and does not check the server again.
- Tomcat now enforces `spiffe.ssl.allowed-ids` during the TLS handshake, as Reactor Netty does. Spring Boot configures
  Tomcat from a bundle's stores only, so it accepted any SVID from a trusted trust domain; the starter now gives Tomcat
  an SSL context built from the bundle's SPIFFE key and trust managers.
- `spiffe.enabled=false` now also switches off the SSL bundle, JWT resource server and actuator auto-configurations,
  even when the application defines its own `SpiffeIdentitySource`.
- `SpiffeAuthorizationManagers.hasSpiffeId()` with no pattern now throws `IllegalArgumentException` instead of
  granting every SPIFFE ID.
- `spiffe.mtls.server.exclude-paths` could be bypassed with a non-canonical path: `/actuator/..;/admin` matched
  `/actuator/**` while the container served `/admin`. Exclusion now applies only to canonical paths (no dot segments,
  `;` parameters, `%` escapes, empty segments or backslashes); any other path is enforced.
