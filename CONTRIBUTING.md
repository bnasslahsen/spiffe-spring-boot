# Contributing

Contributions are welcome: bug reports, documentation, tests and code. Everyone taking part follows the
[Code of Conduct](CODE-OF-CONDUCT.md), and [GOVERNANCE.md](GOVERNANCE.md) describes how decisions are made.

Report suspected vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in a public issue.

## Build and test

Java 25 builds the project (the jars target Java 17, as Spring Boot does); the Maven wrapper brings Maven.

```sh
./mvnw verify              # every module and every test, with no agent, cluster or cloud account
./mvnw verify -Pspire      # also the *IT classes against a real SPIRE server and agent (needs Docker)
./mvnw verify -Pcoverage   # also the aggregate JaCoCo report in spiffe-spring-boot-starter/target/site/jacoco-aggregate
```

`./mvnw verify` must stay free of live infrastructure: the tests use an in-process fake Workload API on real unix
sockets, a throwaway SPIFFE PKI and a JWT minter (in core's test-jar, `io.spiffe.springboot.test`). The `-Pspire`
tests start SPIRE and the test application in containers with Testcontainers, so they run the same way on Linux and
macOS, from Maven or straight from the IDE (no image to build); they are skipped where Docker is missing. CI runs them on
every push and pull request. Changes to TLS, rotation or the Workload API client should be checked with them.

The documentation lives in [`docs/`](docs) as Markdown, built into the website with MkDocs (see
[docs/website/README.md](docs/website/README.md)). A new feature or property is documented there in the same pull request.

## Coding conventions

The code follows [java-spiffe](https://github.com/spiffe/java-spiffe):

- 4-space indent (no tabs), 8-space continuation, `} catch`/`} else`/`} finally` on the closing-brace line, lines of
  at most 120 characters.
- Imports: all non-JDK imports sorted, a blank line, `javax.*` then `java.*`, a blank line, static imports.
- Exceptions live in an `exception` sub-package; public helpers that are not API live in `internal` sub-packages,
  which the Javadoc jar leaves out.
- Public and protected API carries full Javadoc (summary sentence, `@param`, `@return`, `@throws`). Other comments
  stay at one line, and only explain a non-obvious why. In `@ConfigurationProperties` classes the field's Javadoc is
  the published property description.
- Reuse java-spiffe before writing code: the Workload API client is its `DefaultWorkloadApiClient`, TLS uses
  java-spiffe-provider's `SpiffeKeyManager`, `SpiffeTrustManager` and `SpiffeSslContextFactory`. Features that belong
  in java-spiffe go upstream.
- Dependency versions: set only those that neither Spring Boot nor java-spiffe manage. gRPC and protobuf follow
  Spring Boot's managed versions; if one must differ, override Spring Boot's version property rather than importing a
  competing BOM.
- No vendor-specific code: the starter works with any SPIFFE Workload API implementation.

## Commits and pull requests

- Sign off every commit (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/), as in java-spiffe:
  `fix(jwt): ...`, `feat(web): ...`, `docs: ...`, `test: ...`, `chore(deps): ...`.
- Keep pull requests small and focused, fill in the template (what, why, how tested), and add an entry to the
  `[Unreleased]` section of [CHANGELOG.md](CHANGELOG.md) for user-visible changes.
- CI must pass and a maintainer must approve the change.

## Releasing

Maintainers release from `main`:

1. Move the `[Unreleased]` entries of `CHANGELOG.md` under the new version and merge that change.
2. Run `./mvnw release:prepare`. It sets the release version, tags `vX.Y.Z`, moves `main` to the next `-SNAPSHOT`
   and pushes both. Do not run `release:perform`.
3. The tag starts the **Release Build** workflow, which signs the artifacts and publishes them to Maven Central.
4. Publish the GitHub release for the tag with the changelog entries.

Every push to `main` also publishes the current `-SNAPSHOT` to the Maven Central snapshot repository (**Snapshot**
workflow). Both workflows use the repository secrets `SONATYPE_USERNAME` and `SONATYPE_PASSWORD` (a Central Portal
user token), and the release also uses `PGP_PRIVATE_KEY` and `PGP_KEY_PASSPHRASE`, the same names as java-spiffe.
