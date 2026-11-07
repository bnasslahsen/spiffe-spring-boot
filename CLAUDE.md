# CLAUDE.md

This repo is `spring-boot-spiffe-starter`: SPIFFE workload identity for Spring Boot 4.1 (Java 21), backed
by any SPIFFE Workload API (SPIRE agent, CyberArk SWA swa-agent) or, optionally, SWA agentless mode.
Maven multi-module; `./mvnw verify` from the root runs every test with no live infrastructure.
The demo app and the end-to-end scripts live in the separate `spring-boot-spiffe-sample` repo.

## Code comment style

Every source file keeps comments to one line at most — no multi-line `/* */` blocks, no
multi-paragraph Javadoc. A Javadoc keeps only its one-line summary; drop `@param`/`@return`/extra
prose. Default to no comment at all; add a single line only when the WHY is non-obvious.
