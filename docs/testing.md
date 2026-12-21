---
description: "How SPIFFE Spring Boot is tested: without infrastructure on every build, and against a real SPIRE server and agent with Testcontainers."
---

# Testing

SPIFFE Spring Boot is tested at two levels: every test runs without any infrastructure, and integration tests run the starter against a real SPIRE server and agent.

## Tested without infrastructure

The build (`./mvnw verify`) needs no agent, cluster or cloud account:

- a fake Workload API serves real unix sockets, enforces the `workload.spiffe.io` header, and pushes rotations;
- a throwaway SPIFFE PKI and a JWT minter supply certificates and tokens;
- real Tomcat, Jetty and Reactor Netty servers start with `server.ssl.bundle=spiffe` and are rotated while running.

CI runs these tests on Java 17, 21 and 25, on Linux and macOS, on every push and pull request, and every day against the first and the latest release of each older Spring Boot 4 line.

## Tested against SPIRE

`./mvnw verify -Pspire` adds the `*IT` classes of the starter. They start a SPIRE server and a SPIRE agent with Testcontainers and register workload entries, one Unix user per workload. Each test application runs in its own JRE container, started from the test classpath (no image is built), as the Unix user of its workload, and reads the agent's socket from a Docker volume: the agent attests it as it would any workload. The tests call the applications from outside, over their HTTPS port and a management port; the callers' SVIDs and JWT-SVIDs are minted by the SPIRE server or fetched by another test application from the agent.

<!-- cols: 1,3 -->
| Test | Checks |
|-------------------|-----------------------------------------------------|
| Identity | The auto-configured identity source gets its SVID from the agent; the X.509 bundle holds the SPIRE server's authorities; the `spiffe` health indicator is `UP`. |
| Attestation | An application that asks for the entry registered for another Unix user never gets it: its startup fails with the starter's message. |
| mTLS (Tomcat and Reactor Netty) | A caller on `spiffe.ssl.allowed-ids` gets through, sees the server's SPIFFE ID and is seen by the server through `@SpiffePeer`; a caller from the same trust domain that is not on the list, or one without an SVID, is refused at the handshake. |
| JWT-SVIDs | A JWT-SVID that another application fetched from the agent for the server's audience is accepted and its subject is the caller; a token for another audience, from a caller that is not allowed, or no token at all gets `401`. |
| Rotation | With 30-second SVIDs, handshakes present the new certificate after the agent rotates it, and the allow-list still refuses the caller that is not allowed. |
| Agent restart | While the agent is down the identity keeps its last SVID; once the agent is back the watch reconnects and new SVIDs arrive. |

The tests run wherever Docker runs, on Linux and macOS, from Maven or from the IDE; without Docker they are skipped, not failed. CI runs them on Linux on every push and pull request (GitHub's macOS runners have no Docker).

```shell
./mvnw verify -Pspire -pl spiffe-spring-boot-starter -am
```
