# Changelog

## [Unreleased]

First version: SPIFFE workload identity for Spring Boot 4.0 to 4.2 and Java 17 or later, built on java-spiffe 0.10.1.

- **Identity** from any SPIFFE Workload API: the socket comes from `spiffe.workload-api.socket`,
  `SPIFFE_ENDPOINT_SOCKET` or a well-known SPIRE path; SVIDs and bundles rotate with no restart, and the watches
  reconnect with backoff.
- **mTLS** through a `spiffe` SSL bundle for Tomcat, Jetty and Reactor Netty servers and for `RestClient`,
  `RestTemplate` and `WebClient`; peers are verified by SPIFFE ID, also on resumed TLS sessions
  (except by the Reactor Netty client; see the README's known limitations).
- **Authorization by SPIFFE ID**: allow-lists, rules per path, an audit mode, `@SpiffePeer`, and Spring Security
  integration for servlet and WebFlux applications.
- **JWT-SVIDs**: a Spring Security `JwtDecoder` that validates them against the live JWT bundles, and a `RestClient`
  interceptor and a `WebClient` filter that attach cached ones to outgoing calls.
- **Operations**: a `spiffe` health indicator and info contributor, Micrometer meters, and Spring AOT support.
- **A Spring-free core module** usable from any Java application.
- **Tests** that need no infrastructure, and integration tests against a real SPIRE server and agent.
