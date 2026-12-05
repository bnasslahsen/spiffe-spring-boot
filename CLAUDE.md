# CLAUDE.md

This repo is `spiffe-spring-boot` (github.com/bnasslahsen/spiffe-spring-boot): SPIFFE workload identity for Spring Boot 4.2 (Java 25), backed
by any SPIFFE Workload API implementation (such as a SPIRE agent). The project stays vendor-neutral: no
vendor-specific modules or protocols.
Maven multi-module; `./mvnw verify` from the root runs every test with no live infrastructure.
Modules form a chain: starter (no code) → autoconfigure → core (Spring-free); keep the module tables in README.md and
`site/src/docs/asciidoc/modules.adoc` and `docs/diagrams/draw.mjs` in step with the POMs. Since JDK 23 javac ignores
processors found on the classpath, so Spring's processors are declared in autoconfigure's `annotationProcessorPaths`.
`-Pcoverage` adds JaCoCo (aggregated in the starter); CI then runs `sonar:sonar` against SonarCloud
(project `bnasslahsen_spiffe-spring-boot`) when the `SONAR_TOKEN` secret is set.
The root POM inherits `spring-boot-starter-parent` (as springdoc-openapi does): gRPC and protobuf
(and protoc) follow Boot's managed `grpc-java.version`/`protobuf-java.version` so tests run against what
a Boot app resolves; if a version must ever differ, override Boot's property, never import a competing BOM. The `gpg`
profile carries the Maven Central release plumbing.
Naming follows Boot's third-party rule (the `spring-boot` prefix is reserved for Spring): groupId
`io.github.bnasslahsen` (a staging namespace until the move to the spiffe org), artifacts `spiffe-spring-boot-*`,
packages `io.spiffe.springboot.*`.
The documentation site lives in `site/` (its own Maven build, not a reactor module) and the `Site` workflow
deploys it to https://bnasslahsen.github.io/spiffe-spring-boot/.
The demo app and the end-to-end scripts live in the separate `spiffe-spring-boot-sample` repo.

## Coding conventions

The code follows github.com/spiffe/java-spiffe so it can move into the spiffe org unchanged:
- 4-space indent (no tabs), 8-space continuation, `} catch`/`} else`/`} finally` on the closing-brace line.
- Imports: all non-JDK imports sorted, a blank line, `javax.*` then `java.*`, a blank line, static imports.
- Exceptions live in an `exception` sub-package (`io.spiffe.springboot.core.exception`).
- Public helpers that are not API live in `internal` sub-packages, which the Javadoc jar leaves out; generated
  gRPC code stays in the `grpc` package, also left out.

## Code comment style

Public and protected API carries full Javadoc, as in java-spiffe: a summary sentence, an optional `<p>`
paragraph when behaviour is non-obvious, then `@param` for every parameter, `@return` for every non-void method
and `@throws` for declared and deliberately thrown exceptions. Records document their components with `@param`;
In `@ConfigurationProperties` classes the private field's one-line Javadoc is the published property description
(Spring's configuration metadata), so edit it with care.
`@Override` methods inherit their Javadoc. Every top-level type's Javadoc ends with a blank ` *` line and
`@author bnasslahsen`. Everything else (`//` comments, Javadoc on package-private and private members) stays
at one line at most; default to no comment at all and add one only when the WHY is non-obvious.
