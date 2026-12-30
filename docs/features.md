---
description: "Everything SPIFFE Spring Boot auto-configures: the spiffe SSL bundle, rotation, per-service bundles, SPIFFE ID authorization, @SpiffePeer, Spring Security, JWT-SVIDs and Actuator."
---

# Features: mTLS, authorization, JWT-SVIDs and Actuator

Everything on this page is auto-configured. Each feature only switches on when its trigger is present, so you pay for nothing you do not use. Every feature also requires `spiffe.enabled` (`true` by default), and all of them except the Spring Security helpers need an identity source.

<!-- cols: 2,3 -->
| Feature | Activated when |
|-----------------------------|-------------------------------------------|
| [`SpiffeIdentitySource` bean](#identity-source) | a Workload API socket is found and the application defines no `SpiffeIdentitySource` bean of its own |
| [`spiffe` SSL bundle](#ssl-bundle) | an identity source exists, unless `spiffe.ssl.enabled=false` |
| [Extra bundles with their own allow-list](#per-service-bundles) | `spiffe.ssl.bundles.<name>.allowed-ids` is set |
| [Peer authorization filter](#peer-authorization) | web app (servlet or WebFlux); it enforces once `spiffe.mtls.server.allowed-ids` is set, and otherwise only records the caller for `@SpiffePeer` |
| [`@SpiffePeer` argument](#spiffe-peer) | web app (servlet or WebFlux) |
| [Spring Security integration](#spring-security) | Spring Security is on the classpath |
| [JWT-SVID client support](#jwt-svid-client) | always as beans; on every client with `spiffe.jwt.client.auto-apply=true` |
| [JWT-SVID resource server](#jwt-svid-resource-server) | Spring Security's `JwtDecoder` is on the classpath and `spiffe.jwt.resource-server.audiences` is set |
| [Health and info](#actuator) | Actuator is on the classpath |
| [Metrics](#metrics) | Micrometer is on the classpath |
| [Rotation event](#rotation-event) | always |
| [Startup failure analysis](#failure-analysis) | always |

## The identity source { #identity-source }

`SpiffeIdentitySource` is the one bean everything else builds on. Inject it when you need the identity directly:

<!-- cols: 2,3 -->
| Method | Returns |
|-----------------------------|-------------------------------------------|
| `spiffeId()` | this workload's SPIFFE ID |
| `x509Svid()` | the current X.509-SVID (certificate chain and private key) |
| `x509Bundles()` | the trusted X.509 bundles, one per trust domain |
| `snapshot()` | SVID, bundles and validity, read atomically |
| `fetchJwtSvid(audience, ...)` | a JWT-SVID for the audiences, cached until it nears expiry |
| `jwtBundles()` | the JWT signing keys used to validate inbound JWT-SVIDs |
| `addListener(listener)` | a callback on every rotation |
| `sourceType()` | where the identity comes from, such as `workload-api` |

```java
identity.addListener(snapshot -> log.info("SVID rotated, now valid until {}", snapshot.expiresAt()));
```

## The `spiffe` SSL bundle { #ssl-bundle }

The starter registers a Spring Boot [SSL bundle](https://docs.spring.io/spring-boot/reference/features/ssl.html) named `spiffe`. Anything in Spring Boot that accepts a bundle name accepts it:

<!-- cols: 2,3 -->
| Where | How |
|-----------------------------|-------------------------------------------|
| Embedded server (Tomcat, Jetty or Reactor Netty) | `server.ssl.bundle=spiffe` |
| Every Boot-built HTTP client | `spring.http.clients.ssl.bundle=spiffe` |
| One `RestClient` | `builder.apply(restClientSsl.fromBundle("spiffe"))` |
| One `WebClient` | `builder.apply(webClientSsl.fromBundle("spiffe"))` |

To restrict which peers the `spiffe` bundle accepts, set `spiffe.ssl.allowed-ids` ([patterns](#id-patterns)). It applies during the TLS handshake on both sides: a server using the bundle refuses other clients, and a client using it refuses other servers. Tomcat, Jetty and Reactor Netty all enforce it. An empty list accepts SVIDs from the workload's own trust domain only, not from the trust domains the agent federates with; `*` accepts any SVID that chains to a trusted bundle. The check also runs when a TLS session is resumed; see the [FAQ](faq.md#resumed-sessions).

### Rotation without restarts { #rotation }

When the agent pushes a new SVID, the starter updates the bundle:

**Tomcat**, **Jetty**, **Reactor Netty** and every HTTP client read the current SVID at each TLS handshake through live key and trust managers, so nothing needs a restart. The integration tests rotate both servers while they run.

### SPIFFE ID checks instead of hostnames { #spiffe-id-check }

SVIDs normally carry no DNS name, so classic hostname verification would fail. The starter's trust manager checks the peer's SPIFFE ID instead, and plain HTTPS clients keep working. This holds for the JDK, Reactor Netty, Jetty and Apache HttpClient 5 clients that Spring Boot builds; see the [FAQ](faq.md#hostname-verification) for clients built by hand.

## One bundle per upstream service { #per-service-bundles }

When a client must only ever talk to one service, give it its own bundle and allow-list. The TLS handshake then fails for any other server, even one from your own trust domain. A bundle named `spiffe` here replaces the default bundle's allow-list:

```yaml
spiffe:
  ssl:
    bundles:
      orders:
        allowed-ids: spiffe://example.org/ns/shop/sa/orders
```

```java
RestClient orders = builder.apply(ssl.fromBundle("orders")).build();
```

## Authorizing callers by SPIFFE ID { #peer-authorization }

Set an allow-list and the starter adds a filter to servlet and WebFlux applications:

```yaml
spiffe:
  mtls:
    server:
      allowed-ids:
        - spiffe://example.org/ns/shop/sa/frontend
        - spiffe://example.org/ns/ops/*
      exclude-paths: /actuator/**,/error     # the default, which follows management.endpoints.web.base-path
```

- No client certificate: `401 Unauthorized`.
- A SPIFFE ID that is not allowed: `403 Forbidden`.
- An empty list enforces nothing; the filter still records the caller for [`@SpiffePeer`](#spiffe-peer).

### Trying an allow-list before enforcing it { #audit-mode }

Set `spiffe.mtls.server.mode=audit` to roll an allow-list out safely. Nothing is refused; each request that would get a `401` or a `403` is logged at WARN instead, at most once a minute per caller, with control characters in the path replaced:

```text
SPIFFE audit: GET /orders would be refused (403, SPIFFE ID spiffe://example.org/ns/shop/sa/cart is not allowed); allowed because spiffe.mtls.server.mode=audit; this caller is logged at most once a minute
```

Deploy with `audit`, read the log until it only shows callers you mean to refuse, then switch back to `enforce` (the default). Audit mode applies to this filter only: `spiffe.ssl.allowed-ids` is always enforced during the TLS handshake.

Exclude paths only apply to canonical request paths. A path with `.` or `..` segments, `;` parameters, `%` escapes, `//` or `\` is always enforced, so `/actuator/..;/admin` cannot slip past `/actuator/**`.

### ID patterns

Every `allowed-ids` property in the starter accepts four forms:

<!-- cols: 2,3 -->
| Pattern | Matches |
|-----------------------------|-------------------------------------------|
| `spiffe://example.org/ns/a/sa/b` | exactly that workload |
| `spiffe://example.org/ns/a/*` | any ID under that path |
| `spiffe://example.org` | any ID in the trust domain |
| `*` | any ID from a trusted bundle, federated trust domains included |

An empty `spiffe.ssl.allowed-ids`, `spiffe.ssl.bundles.<name>.allowed-ids` or `spiffe.jwt.resource-server.allowed-ids` accepts the workload's own trust domain only, as java-spiffe makes accepting any ID an explicit choice; write `*` to accept federated trust domains too.

Patterns are checked at startup: an invalid one fails the application rather than silently matching nothing.

### Rules per path { #authorization-rules }

One list for the whole application is rarely enough. Rules give some paths their own list, for applications that do not use Spring Security; with Spring Security, write these rules in its `authorizeHttpRequests` with [`SpiffeAuthorizationManagers`](#spring-security) instead, and leave `rules` empty. The rules are the starter's default `SpiffeAuthorizationPolicy`, so [your own policy](#authorization-policy) replaces them:

```yaml
spiffe:
  mtls:
    server:
      rules:
        - paths: /admin/**
          allowed-ids: spiffe://example.org/ns/ops/*
        - paths: /orders/**
          methods: POST,DELETE
          allowed-ids: spiffe://example.org/ns/shop/sa/batch
      allowed-ids: spiffe://example.org/ns/shop/*    # everything else
```

- Rules are tried in order, and the first whose paths match decides. `allowed-ids` covers what no rule matches; when it is empty, those requests are not checked.
- `methods` is optional. Above, only the batch job may write orders, and the whole `shop` namespace may read them. `GET` covers `HEAD` too, since Spring MVC and WebFlux answer `HEAD` with the `GET` handler.
- A rule needs at least one path and at least one ID. Startup fails otherwise.
- `exclude-paths` comes first: an excluded path is never checked.

Paths are relative to the context path and use the syntax of Spring MVC and WebFlux mappings. They are matched the way those frameworks match a request to a handler: each segment is decoded and its `;parameters` dropped, so `/%61dmin/x` and `/admin;v=1/x` are under the `/admin/**` rule. A path that could still be read in two ways is refused for every caller while rules are in place: one with a `.` or `..` segment, `//`, a backslash, or an encoded `/`, `\`, `.` or `%`.

### Your own policy { #authorization-policy }

The filter takes its decisions from a `SpiffeAuthorizationPolicy`. Define a bean of that type and it replaces the lists and rules above, for example to ask a policy engine:

```java
@Bean
SpiffeAuthorizationPolicy policy(Entitlements entitlements) {
    return request -> request.hasPeer()
            && entitlements.allows(request.peer(), request.method(), request.path())
            ? Decision.allow() : Decision.deny("not entitled");
}
```

`request.peer()` is `null` when the caller presented no SVID. A refusal becomes a 401 for such a caller and a 403 for the others. `exclude-paths` still applies before the policy is asked. The policy runs on the request thread, so one that calls a remote service should cache its answers. `request.path()` is the path as the caller sent it, not decoded: a policy that matches on it needs the same care as the rules above.

### Changing the lists while the application runs { #refreshing-lists }

`spiffe.mtls.server.allowed-ids`, `spiffe.mtls.server.rules`, `spiffe.ssl.allowed-ids` and `spiffe.ssl.bundles.<name>.allowed-ids` are read from the bound configuration properties on every request and every handshake. When something binds those properties again, the new lists apply at once, with no restart. Spring Cloud's configuration refresh does that for every `@ConfigurationProperties` bean; the starter does not depend on it.

If a new list is invalid, the last valid one stays in force and a warning is logged. A mistake in a refresh neither opens the application nor closes it.

An empty list accepts more than a list with entries (any SPIFFE ID for the mTLS lists, the workload's trust domain for the SSL bundles), so a refresh that would empty a list that was not empty, or remove every rule and list, is ignored the same way, with a warning: only a restart opens an application. A list is bound from one property source, so a refresh must carry a whole rule, not one of its fields.

Bundles are registered at startup: adding or removing an entry of `spiffe.ssl.bundles` needs a restart.

## Knowing who called: `@SpiffePeer` { #spiffe-peer }

Controllers can receive the caller's SPIFFE ID as an argument, in Spring MVC and WebFlux alike, as a `SpiffeId` or a `String`:

```java
@GetMapping("/hello")
Map<String, String> hello(@SpiffePeer SpiffeId caller) {
    return Map.of("caller", caller.toString());
}
```

Without a client certificate the request gets `401`; use `@SpiffePeer(required = false)` to receive `null` instead.

## Spring Security

With Spring Security on the classpath, one line adds SPIFFE authentication to a filter chain:

```java
import static io.spiffe.springboot.security.SpiffeAuthorizationManagers.hasSpiffeId;
import static io.spiffe.springboot.security.SpiffeHttpConfigurer.spiffe;

@Bean
SecurityFilterChain security(HttpSecurity http) throws Exception {
    return http
        .with(spiffe(), Customizer.withDefaults())
        .authorizeHttpRequests(requests -> requests
            .requestMatchers("/admin/**").access(hasSpiffeId("spiffe://example.org/ns/ops/*"))
            .anyRequest().authenticated())
        .build();
}
```

`spiffe()` makes the caller's SPIFFE ID, read from its client certificate, the authenticated principal: `Authentication.getName()` is the SPIFFE ID. The server must ask for client certificates: `server.ssl.bundle=spiffe` with `server.ssl.client-auth` set to `need`, or to `want` when some callers have none.

It is built to be added to an application that already has a login:

- it configures X.509 authentication for that chain only, and adds no `UserDetailsService` bean, so form login, HTTP basic or OAuth2 keep their own users;
- a request with no client certificate, or with one that is not an X.509-SVID, is left to the chain's other authentication mechanisms;
- every workload gets the authority `ROLE_WORKLOAD`, which no user has unless you give it to them. Change it with `spiffe().authorities("ROLE_SERVICE")`, or derive it from the ID with `spiffe().authorities(id -> ...)`.

Authorize with the same [patterns](#id-patterns) as everywhere else: `SpiffeAuthorizationManagers.hasSpiffeId(...)` and `inTrustDomain(...)`. `hasSpiffeId()` needs at least one pattern, and both grant only a SPIFFE ID that the caller's X.509-SVID or a validated JWT-SVID proves: a user, or a login merely named like a SPIFFE ID, is refused.

### WebFlux

`ServerHttpSecurity` has no `with(...)`, so the reactive form is a customizer for its `x509` step:

```java
@Bean
SecurityWebFilterChain security(ServerHttpSecurity http) {
    return http
        .x509(SpiffeServerHttpSecurity.spiffeX509())
        .authorizeExchange(exchanges -> exchanges.anyExchange().authenticated())
        .build();
}
```

### Method security

The bean `spiffeAuthz` brings the same checks to `@PreAuthorize`. They work for X.509-SVID and JWT-SVID callers alike:

```java
@PreAuthorize("@spiffeAuthz.hasId(authentication, 'spiffe://example.org/ns/ops/*')")
void purge() { ... }

@PreAuthorize("@spiffeAuthz.inTrustDomain(authentication, 'example.org')")
void report() { ... }

@PreAuthorize("@spiffeAuthz.isWorkload(authentication)")   // any workload, no user
void sync() { ... }
```

To wire X.509 authentication yourself, the `SpiffeIdX509PrincipalExtractor` bean is still there for `http.x509(x509 -> x509.x509PrincipalExtractor(extractor))`.

## JWT-SVIDs on outbound calls { #jwt-svid-client }

Use JWT-SVIDs when TLS does not reach the service end to end, for example behind an ingress or a service mesh that terminates it. The starter provides an interceptor for `RestClient` and an exchange filter for `WebClient`:

```java
RestClient payments = builder
    .baseUrl("https://payments.internal")
    .requestInterceptor(spiffeJwtClientHttpRequestInterceptor)
    .build();
```

The audience of each token is resolved in this order:

1. a request attribute: `.attribute(SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE, "payments")`;
2. the target host: `spiffe.jwt.client.audiences.<host:port>`, then `spiffe.jwt.client.audiences.<host>` (a `host:port` key only matches URLs with that explicit port);
3. the default: `spiffe.jwt.client.default-audience`.

When no audience applies, the request goes out without a token. A request that already has an `Authorization` header keeps it.

```yaml
spiffe:
  jwt:
    client:
      audiences:
        payments.internal: spiffe://example.org/payments
      auto-apply: true    # add the token to every RestClient, RestTemplate and WebClient Boot builds
```

A JWT-SVID is a bearer token: whoever receives it can present it to any service that accepts its audience until it expires. So with `auto-apply`, name the hosts in `spiffe.jwt.client.audiences`; startup fails if `spiffe.jwt.client.default-audience` is set too, since every client Spring Boot builds would then send a token to every host it calls, third parties included. Keep the default audience for clients you wire the interceptor into yourself, such as one with a `baseUrl` on your own services.

Tokens are cached per audience and renewed at half-life, or `spiffe.jwt.client.refresh-margin` before expiry, whichever comes first. At half-life the renewal runs in the background while the current token keeps being served, so calls only wait for the agent when there is no usable token. The cache keeps `spiffe.jwt.client.cache-size` audiences (256 by default) and evicts the least recently used.

## Validating inbound JWT-SVIDs { #jwt-svid-resource-server }

Name the audiences you accept, and Spring Security's resource server validates bearer JWT-SVIDs against the agent's JWT bundles:

```yaml
spiffe:
  jwt:
    resource-server:
      audiences: spiffe://example.org/payments
      allowed-ids: spiffe://example.org/ns/shop/*    # optional: restrict callers too
```

```java
@Bean
SecurityFilterChain api(HttpSecurity http) throws Exception {
    return http
        .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
        .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))
        .build();
}
```

The JWT's `sub` is the caller's SPIFFE ID:

```java
@GetMapping("/api/payments")
String payments(@AuthenticationPrincipal Jwt jwt) {
    return "called by " + jwt.getSubject();
}
```

Servlet applications get a `SpiffeJwtDecoder`; reactive ones a `ReactiveJwtDecoder` that runs the same validation off the event loop.

### Alongside an identity provider { #jwt-coexistence }

An application that already validates user tokens keeps doing so. If it has one other decoder, its own `JwtDecoder` bean or the one Spring Boot builds from `spring.security.oauth2.resourceserver.jwt.issuer-uri`, `jwk-set-uri` or `public-key-location`, the starter leaves that decoder in place and puts a `@Primary` routing decoder in front of it:

<!-- cols: 2,3 -->
| Bearer token | Validated by |
|-----------------------------|-------------------------------------------|
| its `sub` claim is a SPIFFE ID (`spiffe://...`) | the SPIFFE decoder: signature against the agent's JWT bundles, expiry, `spiffe.jwt.resource-server.audiences` and `allowed-ids` |
| anything else | the existing decoder, unchanged |

The `sub` claim is read before validation only to choose a decoder. Each token is then validated in full by that one decoder, and there is no fallback: a token the SPIFFE decoder refuses is not offered to the other decoder, nor the reverse. So a token signed by your identity provider that claims a SPIFFE ID is refused, and so is a JWT-SVID with the wrong audience.

> [!IMPORTANT]
> Once both kinds are accepted, `authenticated()` is true for users and for workloads. A rule meant for one kind has to say so. `SpiffeAuthorizationManagers` only grants a JWT-SVID that the SPIFFE decoder validated, so a workload-only rule is:
>
> ```java
> .requestMatchers("/internal/**").access(SpiffeAuthorizationManagers.inTrustDomain("example.org"))
> ```

The starter stays out when the application has several `JwtDecoder` beans, or passes a decoder explicitly with `oauth2.jwt(jwt -> jwt.decoder(...))`, or uses an `AuthenticationManagerResolver`: it is then already choosing between decoders, and can use `SpiffeJwtDecoder` as one of them. Set `spiffe.jwt.resource-server.coexist=false` to accept JWT-SVIDs only, as before this behaviour was added; Spring Boot's own decoder then backs off.

## Health and info { #actuator }

With Actuator present, the starter contributes:

- a `spiffe` **health indicator**, which is DOWN when the SVID is missing, expired, or has less than a fifth of its lifetime left (`spiffe.health.min-remaining-ratio`, `0.2` by default), a sign that rotation has stalled. Set `spiffe.health.min-remaining` for a fixed threshold instead;
- a `spiffe` **info contributor** with the SPIFFE ID, the identity source and the SVID validity.

Disable either one the usual Spring Boot way: `management.health.spiffe.enabled=false` or `management.info.spiffe.enabled=false`. Spring Boot's own SSL health and info contributors list the `spiffe` bundle too; they only report a certificate once it has expired, while the `spiffe` indicator warns before.

## Metrics

With Micrometer present, as it is with Actuator, the starter registers these meters in the application's `MeterRegistry`:

<!-- cols: 2,2,4 -->
| Meter | Type | Meaning |
|-------------------|-------------------|------------------------------------|
| `spiffe.x509.svid.remaining` | gauge, seconds | Time until the current X.509 SVID expires. A value that keeps falling towards zero means rotation has stalled |
| `spiffe.x509.svid.rotations` | counter | SVIDs replaced since startup |
| `spiffe.source.errors` | counter | Errors the identity source reported and recovered from, such as a broken Workload API watch |
| `spiffe.jwt.svid.fetch` | timer, tag `outcome` (`success` or `failure`) | JWT-SVID requests sent to the agent. A JWT-SVID served from the cache is not counted |
| `spiffe.peer.denied` | counter, tags `status` (`401` or `403`) and `mode` (`enforce`, or `audit` for a request [audit mode](#audit-mode) let through) | Requests refused by the [peer authorization filter](#peer-authorization) |

No meter has a SPIFFE ID or a request path as a tag, so the number of time series does not grow with the number of callers. A typical alert is `spiffe_x509_svid_remaining_seconds` below a fifth of your SVID lifetime.

Turn them off the Spring Boot way, with `management.metrics.enable.spiffe=false`.

To do something else with refused requests, such as writing an audit record, define a `SpiffePeerDenialListener` bean. It receives the status, the caller's SPIFFE ID when there is one, the method, the path, whether the request was refused or [audit mode](#audit-mode) let it through, and the reason the policy gave:

```java
@Bean
SpiffePeerDenialListener auditDenials() {
    return denial -> log.warn("refused {} {} from {} with {}: {}", denial.method(), denial.path(), denial.peer(), denial.status(),
            denial.reason());
}
```

## Rotation event

Each time the X.509 SVID is replaced, the starter publishes a `SpiffeSvidRotatedEvent`:

```java
@EventListener
void onRotation(SpiffeSvidRotatedEvent event) {
    log.info("new SVID for {} expires {}", event.getSpiffeId(), event.getExpiresAt());
}
```

The new SVID is already in use when the listener runs, so nothing has to be done for TLS. Use the event for what the starter cannot know about, such as a connection pool that should drop connections opened with the old certificate. An update that only changes trust bundles does not publish the event, and neither does the first SVID obtained at startup. Listeners run on the identity source's notification thread: a slow one delays later notifications.

## Startup failure analysis { #failure-analysis }

Two startup failures are reported the Spring Boot way, as a description and an action in place of a stack trace:

- no SVID arrived from the Workload API within `spiffe.workload-api.init-timeout`, or the configured socket address is invalid;
- something uses the `spiffe` SSL bundle, for example `server.ssl.bundle=spiffe`, but the bundle was never registered, because no Workload API socket was found or `spiffe.enabled` or `spiffe.ssl.enabled` is `false`.

## Replacing the starter's beans { #replacing-beans }

Define one of these beans and the starter backs off from its own:

<!-- cols: 2,3 -->
| Feature | Bean |
|-----------------------------|-------------------------------------------|
| Identity source | any `SpiffeIdentitySource` |
| SSL bundles | a `SpiffeSslBundleRegistrar` |
| Peer authorization (servlet) | a bean named `spiffePeerAuthorizationFilter` |
| Peer authorization (WebFlux) | a `SpiffePeerWebFilter` |
| Spring Security principal | a `SpiffeIdX509PrincipalExtractor` |
| Method security checks | a bean named `spiffeAuthz` |
| JWT-SVID client | a `SpiffeJwtAudienceResolver`, `SpiffeJwtClientHttpRequestInterceptor` or `SpiffeJwtExchangeFilterFunction` |
| JWT-SVID resource server | a `SpiffeJwtValidator` or `SpiffeJwtDecoder`. Any other single `JwtDecoder` or `ReactiveJwtDecoder` is [combined with the SPIFFE one](#jwt-coexistence) |
| Health and info | beans named `spiffeHealthIndicator` or `spiffeInfoContributor` |

## Next steps { #next-steps .next-steps }

- [Backends](backends.md): SPIRE and other Workload API implementations.
- [Configuration properties](properties.md): the full reference.
- [FAQ](faq.md): caveats and troubleshooting.
