# Changelog

## [Unreleased]

### Removed
- The `spiffe-spring-boot-swa-agentless` module (IDIRA SWA agentless mode), to keep the project vendor-neutral.
  Identity now always comes from a SPIFFE Workload API, or from a `SpiffeIdentitySource` bean the application defines.

### Fixed
- `spiffe.mtls.server.exclude-paths` could be bypassed with a non-canonical path: `/actuator/..;/admin` matched
  `/actuator/**` while the container served `/admin`. Exclusion now applies only to canonical paths (no dot segments,
  `;` parameters, `%` escapes, empty segments or backslashes); any other path is enforced.

### Changed
- Maven groupId is now `io.github.bnasslahsen` (was `org.spiffe-spring-boot`); artifact IDs are unchanged.
- Java packages moved from `org.spiffespringboot.*` to `io.spiffe.springboot.*`.
- `SpiffeIdentityException` moved to `io.spiffe.springboot.core.exception`.
- Implementation helpers moved to `io.spiffe.springboot.core.workloadapi.internal`. They are not public API and may
  change without notice.
- Code style aligned with [java-spiffe](https://github.com/spiffe/java-spiffe).
- Upgraded java-spiffe 0.8.17 → 0.9.0.
