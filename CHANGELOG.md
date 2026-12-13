# Changelog

## [Unreleased]

### Added
- Composite trust for gradual migrations, on the default bundle and on named ones:
  `fallback-trust: system` also trusts servers without an SVID on the JVM's authorities with host name verification,
  so one bundle can serve every outbound call; `hosts.<host>` pins the SPIFFE IDs a destination must present;
  `additional-trust-bundle` names a Spring Boot SSL bundle that also validates client certificates without a SPIFFE
  ID. A certificate that carries a SPIFFE ID is only ever validated as an SVID. Such a bundle does not resume TLS
  sessions. New in the core: `CompositeSpiffeTrustManager` and `FullHandshakeSslContext`.
- SonarCloud analysis in CI, with JaCoCo coverage aggregated across modules (`./mvnw verify -Pcoverage`).

### Changed
- `SpiffeProperties.Ssl.Bundle` is now `SpiffeProperties.Bundle`, and `SpiffeProperties.Ssl` extends it: the default
  bundle and the named ones have the same settings. Property names are unchanged.

### Removed
- The `spiffe-spring-boot-bom` module: applications add only the starter, which already brings every module at one version.
- The `spiffe-spring-boot-autoconfigure` module: its code now lives in `spiffe-spring-boot-starter`, which depends on the
  Spring-free `spiffe-spring-boot-core`.

### Fixed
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

### Changed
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
- Upgraded java-spiffe 0.8.17 → 0.10.0; its versions now come from java-spiffe's BOM. The Workload API watches no longer
  need the starter's own restart on a server-sent `CANCELLED`, which java-spiffe now retries.
