# CLAUDE.md

This repo is `spiffe-spring-boot` (github.com/bnasslahsen/spiffe-spring-boot): SPIFFE workload identity for Spring Boot 4.2 (Java 21), backed
by any SPIFFE Workload API (SPIRE agent, IDIRA SWA swa-agent) or, optionally, SWA agentless mode.
Maven multi-module; `./mvnw verify` from the root runs every test with no live infrastructure.
The root POM inherits `spring-boot-starter-parent` (as springdoc-openapi does): gRPC and protobuf
(and protoc) follow Boot's managed `grpc-java.version`/`protobuf-java.version` so tests run against what
a Boot app resolves; if a version must ever differ, override Boot's property, never import a competing BOM. `spiffe-spring-boot-bom` is published flattened and parent-less; the `gpg`
profile carries the Maven Central release plumbing.
Naming follows Boot's third-party rule (the `spring-boot` prefix is reserved for Spring): groupId
`org.spiffe-spring-boot`, artifacts `spiffe-spring-boot-*`, packages `org.spiffespringboot.*`.
The documentation site lives in `site/` (its own Maven build, not a reactor module) and the `Site` workflow
deploys it to https://bnasslahsen.github.io/spiffe-spring-boot/.
The demo app and the end-to-end scripts live in the separate `spiffe-spring-boot-sample` repo.

## Code comment style

Every source file keeps comments to one line at most — no multi-line `/* */` blocks, no
multi-paragraph Javadoc. A Javadoc keeps only its one-line summary; drop `@param`/`@return`/extra
prose. The one exception: every top-level type's Javadoc ends with a blank ` *` line and
`@author bnasslahsen`. Default to no comment at all; add a single line only when the WHY is non-obvious.
