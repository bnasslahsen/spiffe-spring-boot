---
description: "Answers about SPIFFE Spring Boot: hostname verification, Tomcat allow-lists, rotation, startup timeouts, mTLS versus JWT-SVIDs, and running without an agent."
---

# FAQ and Troubleshooting

## General

### What is SPIFFE, and do I need to know it to use the starter? { #what-is-spiffe }

[SPIFFE](https://spiffe.io) is an open standard for workload identity: it names each service with a URI such as `spiffe://example.org/ns/shop/sa/orders` and proves that name with short-lived certificates or tokens. You only need the basics, which fit in one table on the [Overview](overview.md#spiffe-in-one-minute) page.

### Which Java and Spring Boot versions are supported? { #which-versions }

Java 17 or later, and Spring Boot 4.0, 4.1 or 4.2. The jars target Java 17 and are built against Spring Boot 4.2.1. CI runs every test on Java 17, 21 and 25, on Linux and macOS, on every change, and daily against the first and the latest release of Spring Boot 4.0 and 4.1; the project itself is built with Java 25.

Spring Boot 4.0 does not manage gRPC versions, so on 4.0 the gRPC modules that java-spiffe brings can resolve to different versions. Import `io.grpc:grpc-bom` in your `dependencyManagement` to align them. Spring Boot 4.1 and later do this for you.

Prefer Spring Boot 4.0.9, 4.1.2 or later. On earlier 4.0 and 4.1 releases, Spring Boot replaces an embedded Tomcat's TLS configuration on every bundle update, which drops the SPIFFE SSL context. The starter puts it back after each update, but between the two the allow-list is not applied at the handshake.

### Does it only work on Kubernetes? { #kubernetes-only }

No. It works wherever a SPIFFE agent serves the Workload API: VMs, bare metal or Kubernetes.

### What happens when I run the app without an agent, for example on my laptop? { #without-agent }

If no socket is configured or found, no SPIFFE feature switches on and the app starts exactly as it would without the starter. If the configuration restricts callers (an allow-list, a rule per path, a JWT audience or a `SpiffeAuthorizationPolicy` bean of your own), startup fails instead, because nothing would enforce it: set `spiffe.workload-api.required=false` in your local profile to start anyway. If you set `server.ssl.bundle=spiffe` anyway, startup fails because the bundle does not exist, and the failure report says so; keep that property in a profile that only production uses.

### Is it on Maven Central? { #published }

Not as a release yet. Snapshots of `main` are published to the Maven Central snapshot repository ([`central.sonatype.com/repository/maven-snapshots/`](https://central.sonatype.com/repository/maven-snapshots/){.bare}); [Getting started](getting-started.md#step-1-add-the-starter) shows the repository to add. A snapshot changes with every push to `main`, so pin nothing important to it.

## TLS and rotation

### My HTTP client fails with a hostname verification error. Why? { #hostname-verification }

SVIDs normally carry no DNS name, so classic hostname verification cannot succeed. The starter's trust manager checks the peer's SPIFFE ID instead, which works with the JDK `HttpClient`, Reactor Netty, and the `RestClient` and `WebClient` built on them.

**Apache HttpClient 5** adds its own hostname verifier after the handshake. The starter removes it for clients that Spring Boot builds on a SPIFFE bundle: `RestClient` and `RestTemplate` (`spring.http.clients.imperative.factory=http-components`) and `WebClient` (`spring.http.clients.reactive.connector=http-components`). Clients on any other bundle keep it. If you build an HttpClient by hand with its own API, pass `NoopHostnameVerifier.INSTANCE` to its TLS strategy yourself; the SPIFFE ID check still runs in the bundle's trust manager.

### Do Tomcat and Jetty enforce `spiffe.ssl.allowed-ids`? { #tomcat-allow-list }

Yes, during the TLS handshake, as Reactor Netty does. Spring Boot configures Tomcat and Jetty from a bundle's key and trust stores only, which would accept any SVID from a trusted trust domain, so the starter hands them the `spiffe` bundle's own SSL context instead. For per-request rules, with exclude paths, use the [peer authorization filter](features.md#peer-authorization) (`spiffe.mtls.server.allowed-ids`) or [Spring Security](features.md#spring-security).

### Why is Jetty's host name check off on the `spiffe` bundle? { #jetty-host-check }

Jetty compares the request's host with the names in the server certificate and answers `400` when they differ. An SVID carries no DNS name, so that check would refuse every request. The starter switches it off for connectors that serve a SPIFFE bundle; callers are identified by their SPIFFE ID instead. Connectors on any other bundle keep the check.

### Is the peer checked again when a TLS session is resumed? { #resumed-sessions }

Yes, on Tomcat, Jetty, Reactor Netty and the clients that take the bundle's SSL context: the JDK `HttpClient`, Apache HttpClient 5 and the Jetty client. When a session is resumed, Java's TLS stack does not call the trust manager, so a peer that passed once could keep reconnecting after its SVID expired, its trust domain's authority was removed or it left `spiffe.ssl.allowed-ids`. The `spiffe` bundle's SSL context comes from java-spiffe's `SpiffeSslContextFactory`, which validates the peer again after every handshake, resumed or not; session resumption stays enabled.

Not covered:

- The Reactor Netty client, \`WebClient's default, builds its own context from the bundle's managers, so it does not check the server again on a resumed session.
- A Reactor Netty server whose `server.ssl.server-name-bundles` mix the `spiffe` bundle with other bundles keeps Spring Boot's configuration, without this check, and logs a warning.
- The Jetty client cannot negotiate HTTP/2 on this context; keep it on HTTP/1.1, its default.
- A Jetty server on the `spiffe` bundle runs HTTP/1.1 only, for the same reason: with `server.http2.enabled=true` the starter stops startup with a clear message instead of letting every handshake fail. It also refuses `server.ssl.server-name-bundles` on Jetty, whose bundles the `spiffe` context would replace. Use Tomcat or Reactor Netty for either.

### Do I need to restart the app when the certificate rotates? { #restart-on-rotation }

No. Tomcat, Jetty, Reactor Netty and the HTTP clients read the current SVID at every handshake. The `spiffe` health indicator goes DOWN if no new SVID arrives in time (`spiffe.health.min-remaining-ratio`), so you hear about a stalled rotation before the certificate expires.

### Can Kafka, RabbitMQ, Redis or MongoDB clients use the `spiffe` bundle? { #other-clients }

Spring Boot reads the bundle once, when it builds the client; none of these integrations listens for bundle updates. What matters is what it reads. The bundle's SSL context and its managers read the current SVID at every handshake, so a client built from them follows rotation; its key store is a copy of the SVID it was built from. The starter's tests check both: an SSL context and a key manager taken before a rotation present the new SVID, and the key store keeps the first one.

What each integration reads, from Spring Boot 4.2.0's classes. None of these has been run against a real broker or database:

<!-- cols: 2,3,3 -->
| Integration | Property | Reads, and what follows |
|-------------------|---------------------------|---------------------------|
| Kafka | `spring.kafka.ssl.bundle` (and per client) | The SSL context: follows rotation, peers checked again on resumed sessions |
| RabbitMQ | `spring.rabbitmq.ssl.bundle` | The SSL context: as Kafka |
| RabbitMQ Streams | `spring.rabbitmq.stream.ssl.bundle` | The managers, in a Netty context: follows rotation, peers not checked again on resumed sessions |
| MongoDB | `spring.mongodb.ssl.bundle` | The SSL context: as Kafka |
| Cassandra | `spring.cassandra.ssl.bundle` | The SSL context: as Kafka |
| Elasticsearch | `spring.elasticsearch.restclient.ssl.bundle` | The SSL context: as Kafka |
| Redis, Jedis | `spring.data.redis.ssl.bundle` | The SSL context: as Kafka |
| Redis, Lettuce | `spring.data.redis.ssl.bundle` | The managers, in a Netty context: as RabbitMQ Streams |
| Couchbase | `spring.couchbase.env.ssl.bundle` | The trust manager only: the server is checked by its SPIFFE ID, and the client presents no certificate |

Spring Boot 4.2.0 has no SSL bundle property for Pulsar, Artemis or ActiveMQ. Spring gRPC is a separate project and is not covered here. On either side the other end must speak SPIFFE too: the bundle's trust manager accepts only an SVID from a trusted bundle, so the broker or database must present one, and to accept the client's SVID it must trust your trust domain's bundle (an agent-side helper that writes the SVID and bundle to files is the usual way).

### Startup fails waiting for the first SVID. What should I check? { #startup-timeout }

A socket was found, but the agent sent no SVID within `spiffe.workload-api.init-timeout` (30 seconds by default). Usually:

- the workload is not registered with the SPIRE server (or your agent's server), or its selectors do not match the running process;
- the agent is still starting;
- the socket belongs to another agent.

The error message names the socket the starter used and gives the agent's answer when there is one: `PERMISSION_DENIED: no identity issued` means that the workload is not registered. Check the agent's logs for the attestation result.

## Authorization and JWT-SVIDs

### Should I use mTLS or JWT-SVIDs? { #mtls-or-jwt }

Prefer mTLS whenever the TLS connection reaches your service directly: the identity is proven by the handshake itself. Use JWT-SVIDs when something in between terminates TLS, such as an ingress, an API gateway or a mesh sidecar.

### My Kubernetes probes get 401 or 403. { #exclude-health }

The peer authorization filter does not check the Actuator endpoints (`/actuator/**`, or your `management.endpoints.web.base-path`) and the error page (`/error`, or your `server.error.path`) by default (canonical paths only). If your probes hit other paths, add them to `spiffe.mtls.server.exclude-paths`, or serve Actuator on a separate management port.
