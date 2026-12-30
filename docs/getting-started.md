---
description: "Add SPIFFE workload identity and mutual TLS to a Spring Boot application step by step: dependency, server.ssl.bundle=spiffe, allow-lists, mTLS clients and Kubernetes."
---

# Getting Started with SPIFFE Spring Boot

This guide takes a Spring Boot application from plain HTTP to mutual TLS with SPIFFE identities. You will add the starter, enable mTLS with one property, restrict who may call you, and call another service securely.

## Prerequisites

- Java 17 or later and Spring Boot 4.2.1.
- A SPIFFE agent on the machine or node where the app runs: a [SPIRE agent](https://spiffe.io/docs/latest/try/) or any other SPIFFE Workload API implementation.

## Step 1: Add the starter

> [!IMPORTANT]
> There is no release yet. Snapshots of `main` are published to the Maven Central snapshot repository, so add that repository to your build as shown below.

Add the dependency and the snapshot repository:

```xml title="Maven"
<dependency>
    <groupId>io.github.bnasslahsen</groupId>
    <artifactId>spiffe-spring-boot-starter</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>

<repositories>
    <repository>
        <id>central-snapshots</id>
        <url>https://central.sonatype.com/repository/maven-snapshots/</url>
        <releases><enabled>false</enabled></releases>
        <snapshots><enabled>true</enabled></snapshots>
    </repository>
</repositories>
```

```kotlin title="Gradle"
repositories {
    mavenCentral()
    maven {
        url = uri("https://central.sonatype.com/repository/maven-snapshots/") // until the first release
        mavenContent { snapshotsOnly() }
    }
}

dependencies {
    implementation("io.github.bnasslahsen:spiffe-spring-boot-starter:0.1.0-SNAPSHOT")
}
```

## Step 2: Turn on mutual TLS

Point the server at the `spiffe` SSL bundle the starter registers, and ask clients for their certificate:

```yaml title="application.yaml"
server:
  ssl:
    bundle: spiffe        # present our SVID, verify callers against the trust bundle
    client-auth: need     # every caller must present an SVID
```

```properties title="application.properties"
server.ssl.bundle=spiffe
server.ssl.client-auth=need
```

The server now presents the workload's X.509-SVID and accepts any caller from its own trust domain whose SVID chains to a trusted bundle. When the agent rotates the SVID, the server picks up the new one without a restart. That is all you need to ship. To accept only some callers, add an [allow-list](features.md#peer-authorization) later.

## Step 3: Call another service over mTLS

Build a `RestClient` from the same bundle. It presents your SVID and only trusts servers whose SVID chains to your trust bundle; to accept one service only, give it its own [bundle with an allow-list](features.md#per-service-bundles):

```java
@Service
class OrdersClient {

    private final RestClient orders;

    OrdersClient(RestClient.Builder builder, RestClientSsl ssl) {
        this.orders = builder.baseUrl("https://orders:8443")
            .apply(ssl.fromBundle("spiffe"))
            .build();
    }

    String latest() {
        return this.orders.get().uri("/orders/latest").retrieve().body(String.class);
    }

}
```

To make **every** client built by Spring Boot use the bundle, set `spring.http.clients.ssl.bundle=spiffe` instead. `WebClient` works the same way through `WebClientSsl`.

## Step 4: Run it next to an agent

The starter looks for the Workload API socket in this order:

1. the `spiffe.workload-api.socket` property (`unix:///path` or `tcp://ip:port`);
2. the `SPIFFE_ENDPOINT_SOCKET` environment variable;
3. the first of these well-known paths that exists:

<!-- cols: 3,2 -->
| Path                                    | Agent                     |
|-----------------------------------------|---------------------------|
| `/tmp/spire-agent/public/api.sock`      | SPIRE                     |
| `/run/spire/sockets/agent.sock`         | SPIRE                     |
| `/run/spire/agent-sockets/api.sock`     | SPIRE                     |
| `/spiffe-workload-api/spire-agent.sock` | SPIRE (SPIFFE CSI driver) |

On Kubernetes with the [SPIFFE CSI driver](https://github.com/spiffe/spiffe-csi), mounting the socket is all it takes, because `/spiffe-workload-api/spire-agent.sock` is one of the known paths:

```yaml
spec:
  containers:
    - name: orders
      image: example/orders:1.0
      volumeMounts:
        - name: spiffe-workload-api
          mountPath: /spiffe-workload-api
          readOnly: true
  volumes:
    - name: spiffe-workload-api
      csi:
        driver: csi.spiffe.io
        readOnly: true
```

At startup the app logs the identity it received:

```text
SPIFFE identity spiffe://example.org/ns/shop/sa/orders obtained from the Workload API at unix:///spiffe-workload-api/spire-agent.sock
```

> [!TIP]
> If no socket is found, the starter configures nothing and the app starts as if it were not there, which keeps local development on plain HTTP simple. In production set `spiffe.workload-api.required=true`, so a missing socket fails startup instead. If a socket is found but no SVID arrives within `spiffe.workload-api.init-timeout` (30s by default), startup fails with a message that says what to check.

## Step 5: Check it works

With Actuator on the classpath, the `spiffe` health indicator reports the identity and goes DOWN if rotation stalls:

```shell
curl -s http://localhost:8081/actuator/health/spiffe
```

This assumes Actuator is served on a separate plain-HTTP management port (`management.server.port=8081`, `management.server.ssl.enabled=false`). On the main port, health requests go through mTLS like any other request. With `management.server.ssl.bundle=spiffe` the management port uses mTLS too, and `spiffe.ssl.allowed-ids` applies to it.

You can also inject the identity anywhere:

```java
@RestController
class WhoAmIController {

    private final SpiffeIdentitySource identity;

    WhoAmIController(SpiffeIdentitySource identity) {
        this.identity = identity;
    }

    @GetMapping("/whoami")
    String whoami() {
        return this.identity.spiffeId().toString();
    }

}
```

## Next steps { #next-steps .next-steps }

- [Choose who may call you](features.md#peer-authorization) with an allow-list of SPIFFE IDs, and read the caller with `@SpiffePeer`.
- [Add JWT-SVIDs](features.md#jwt-svid-client) to calls that cross a TLS-terminating proxy.
- [Use Spring Security](features.md#spring-security) to authorize by SPIFFE ID per endpoint.
- [Browse every property](properties.md).
- [See how the starter is tested](testing.md) against a real SPIRE server and agent.
