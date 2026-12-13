# Security policy

This library handles workload identities, TLS trust decisions and token validation, so reports about it are treated as a priority.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability.

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**
([direct link](https://github.com/bnasslahsen/spiffe-spring-boot/security/advisories/new)). Only the maintainers can read the report.

It helps to include:

- the version or commit of `spiffe-spring-boot` and the Spring Boot, Java and java-spiffe versions;
- the relevant `spiffe.*` and `server.ssl.*` configuration;
- what you expected and what happened, for example a caller that should have been refused and was not;
- steps or a small project that reproduce it.

You should get an acknowledgement within a few working days. Once the report is confirmed, the fix is prepared in a
private advisory, released, and then published with credit to the reporter unless they prefer otherwise.

## Supported versions

No version has been released yet. Until the first release, fixes land on `main` and in the `0.1.0-SNAPSHOT` builds
published from it. This section will list the supported release lines once there are some.

## What counts as a vulnerability here

Examples of what should be reported privately:

- a peer accepted at the TLS handshake or by the peer filter although `spiffe.ssl.allowed-ids` or
  `spiffe.mtls.server.allowed-ids` excludes it;
- a JWT-SVID accepted with a wrong audience, an untrusted signer, or after it expired;
- an identity, private key or token exposed in logs, actuator endpoints or error messages;
- a configuration that looks enforcing and silently is not.

Vulnerabilities in [java-spiffe](https://github.com/spiffe/java-spiffe/security) or in SPIRE should be reported to those
projects. If you are not sure where a problem belongs, report it here and it will be forwarded.
