# Changelog

## [Unreleased]

### Added
- SonarCloud analysis in CI, with JaCoCo coverage aggregated across modules (`./mvnw verify -Pcoverage`).

### Removed
- The `spiffe-spring-boot-bom` module: applications add only the starter, which already brings every module at one version.
- The `spiffe-spring-boot-swa-agentless` module (IDIRA SWA agentless mode), to keep the project vendor-neutral.
  Identity now always comes from a SPIFFE Workload API, or from a `SpiffeIdentitySource` bean the application defines.

### Fixed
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
- Java 25 is now the minimum (was Java 21).
- Leaner dependencies: the starter depends on the auto-configuration only (the core comes with it), and the unused
  optional `spring-boot-servlet`, `jakarta.servlet-api`, `spring-security-config` and
  `spring-security-oauth2-resource-server` dependencies are gone. Generated gRPC code no longer needs `javax.annotation-api`.
- Maven groupId is now `io.github.bnasslahsen` (was `org.spiffe-spring-boot`); artifact IDs are unchanged.
- Java packages moved from `org.spiffespringboot.*` to `io.spiffe.springboot.*`.
- `SpiffeIdentityException` moved to `io.spiffe.springboot.core.exception`.
- Implementation helpers moved to `io.spiffe.springboot.core.workloadapi.internal`. They are not public API and may
  change without notice.
- Code style aligned with [java-spiffe](https://github.com/spiffe/java-spiffe).
- Upgraded java-spiffe 0.8.17 → 0.9.0.
