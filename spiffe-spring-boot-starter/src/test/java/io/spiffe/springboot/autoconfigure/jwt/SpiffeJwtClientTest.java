package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.jwt.SpiffeJwtAudienceResolver;
import io.spiffe.springboot.jwt.SpiffeJwtClientHttpRequestInterceptor;
import io.spiffe.springboot.jwt.SpiffeJwtExchangeFilterFunction;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.properties.source.InvalidConfigurationPropertyValueException;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.headerDoesNotExist;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

/**
 * Tests for the JWT-SVID bearer interceptors on RestClient and WebClient.
 *
 * @author bnasslahsen
 */
class SpiffeJwtClientTest {

    private final TestIdentitySource identity = new TestIdentitySource(TestPki.forTrustDomain("example.org"),
            "spiffe://example.org/app");

    private final SpiffeJwtAudienceResolver resolver = new SpiffeJwtAudienceResolver(null,
            Map.of("orders.internal", "orders"));

    @Test
    @DisplayName("a default audience with auto-apply fails startup; host audiences with auto-apply and a default alone start")
    void defaultAudienceWithAutoApply() {
        ApplicationContextRunner runner = new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SpiffeJwtClientAutoConfiguration.class))
                .withBean(SpiffeIdentitySource.class, () -> this.identity);
        runner.withPropertyValues("spiffe.jwt.client.auto-apply=true", "spiffe.jwt.client.default-audience=internal-apis")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(InvalidConfigurationPropertyValueException.class)
                            .hasMessageContaining("spiffe.jwt.client.default-audience");
                });
        runner.withPropertyValues("spiffe.jwt.client.auto-apply=true",
                "spiffe.jwt.client.audiences.payments.internal=payments")
                .run(context -> assertThat(context).hasNotFailed().hasSingleBean(SpiffeJwtAudienceResolver.class));
        runner.withPropertyValues("spiffe.jwt.client.default-audience=internal-apis")
                .run(context -> assertThat(context).hasNotFailed().hasSingleBean(SpiffeJwtAudienceResolver.class));
    }

    @Test
    @DisplayName("audience precedence: request attribute, then host map, then default, else no token")
    void audiencePrecedence() {
        SpiffeJwtAudienceResolver withDefault = new SpiffeJwtAudienceResolver("fallback",
                Map.of("orders.internal", "orders", "billing.internal:8443", "billing"));
        assertThat(withDefault.resolve(URI.create("https://orders.internal/x"), "explicit")).isEqualTo("explicit");
        assertThat(withDefault.resolve(URI.create("https://orders.internal/x"), null)).isEqualTo("orders");
        assertThat(withDefault.resolve(URI.create("https://billing.internal:8443/x"), null)).isEqualTo("billing");
        assertThat(withDefault.resolve(URI.create("https://other/x"), null)).isEqualTo("fallback");
        assertThat(this.resolver.resolve(URI.create("https://other/x"), null)).isNull();
    }

    @Test
    @DisplayName("RestClient gets a bearer JWT-SVID only for calls with a resolvable audience")
    void restClient() {
        RestClient.Builder builder = RestClient.builder()
                .requestInterceptor(new SpiffeJwtClientHttpRequestInterceptor(this.identity, this.resolver));
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        server.expect(requestTo("https://orders.internal/a"))
                .andExpect(header(HttpHeaders.AUTHORIZATION, org.hamcrest.Matchers.startsWith("Bearer ey")))
                .andRespond(withSuccess());
        server.expect(requestTo("https://public.example/b")).andExpect(headerDoesNotExist(HttpHeaders.AUTHORIZATION))
                .andRespond(withSuccess());
        server.expect(requestTo("https://public.example/c"))
                .andExpect(header(HttpHeaders.AUTHORIZATION, org.hamcrest.Matchers.startsWith("Bearer ey")))
                .andRespond(withSuccess());
        RestClient client = builder.build();
        client.get().uri("https://orders.internal/a").retrieve().toBodilessEntity();
        client.get().uri("https://public.example/b").retrieve().toBodilessEntity();
        client.get().uri("https://public.example/c").attribute(SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE, "special")
                .retrieve().toBodilessEntity();
        server.verify();
    }

    @Test
    @DisplayName("WebClient filter adds the token for a resolvable audience and leaves other calls untouched")
    void webClientFilter() {
        SpiffeJwtExchangeFilterFunction filter = new SpiffeJwtExchangeFilterFunction(this.identity, this.resolver);
        ClientRequest[] seen = new ClientRequest[1];
        filter.filter(ClientRequest.create(HttpMethod.GET, URI.create("https://orders.internal/a")).build(), request -> {
            seen[0] = request;
            return Mono.just(ClientResponse.create(org.springframework.http.HttpStatus.OK).build());
        }).block();
        assertThat(seen[0].headers().getFirst(HttpHeaders.AUTHORIZATION)).startsWith("Bearer ey");
        filter.filter(ClientRequest.create(HttpMethod.GET, URI.create("https://public.example/")).build(), request -> {
            seen[0] = request;
            return Mono.just(ClientResponse.create(org.springframework.http.HttpStatus.OK).build());
        }).block();
        assertThat(seen[0].headers().containsHeader(HttpHeaders.AUTHORIZATION)).isFalse();
    }

    @Test
    @DisplayName("WebClient filter reuses the cached JWT-SVID on later calls instead of fetching again")
    void webClientFilterUsesTheCache() {
        SpiffeJwtExchangeFilterFunction filter = new SpiffeJwtExchangeFilterFunction(this.identity, this.resolver);
        List<String> tokens = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            filter.filter(ClientRequest.create(HttpMethod.GET, URI.create("https://orders.internal/a")).build(), request -> {
                tokens.add(request.headers().getFirst(HttpHeaders.AUTHORIZATION));
                return Mono.just(ClientResponse.create(org.springframework.http.HttpStatus.OK).build());
            }).block();
        }
        assertThat(tokens).hasSize(3).containsOnly(tokens.get(0));
        assertThat(this.identity.jwtFetches()).isEqualTo(1);
    }
}
