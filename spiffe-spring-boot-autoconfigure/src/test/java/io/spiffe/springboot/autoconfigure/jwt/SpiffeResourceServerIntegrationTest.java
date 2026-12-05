package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that the resource server accepts valid JWT-SVIDs and rejects the rest.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = SpiffeResourceServerIntegrationTest.App.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=servlet", "spiffe.jwt.resource-server.audiences=orders",
                "spiffe.jwt.resource-server.allowed-ids=spiffe://example.org/ns/demo/*" })
class SpiffeResourceServerIntegrationTest {

    @LocalServerPort
    int port;

    @Autowired
    TestIdentitySource identity;

    @Autowired
    JwtDecoder decoder;

    private int call(String token) throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + this.port + "/api/whoami"));
            if (token != null) {
                request.header("Authorization", "Bearer " + token);
            }
            return client.send(request.build(), HttpResponse.BodyHandlers.ofString()).statusCode();
        }
    }

    @Test
    @DisplayName("Spring Boot's resource server uses the SPIFFE JwtDecoder, so a JWT-SVID is all a caller needs")
    void acceptsJwtSvid() throws Exception {
        assertThat(this.decoder).isInstanceOf(SpiffeJwtDecoder.class);
        JwtMinter minter = this.identity.minter();
        assertThat(call(minter.mint("spiffe://example.org/ns/demo/sa/bob", List.of("orders"), Duration.ofMinutes(5))))
                .isEqualTo(200);
        assertThat(call(minter.mint("spiffe://example.org/ns/demo/sa/bob", List.of("orders"),
                Instant.now().plusSeconds(60), false))).as("no iat").isEqualTo(200);
    }

    @Test
    @DisplayName("wrong audience, disallowed subject, foreign signer and no token are all 401")
    void rejects() throws Exception {
        JwtMinter minter = this.identity.minter();
        assertThat(call(minter.mint("spiffe://example.org/ns/demo/sa/bob", List.of("billing"), Duration.ofMinutes(5))))
                .isEqualTo(401);
        assertThat(call(minter.mint("spiffe://example.org/ns/prod/sa/bob", List.of("orders"), Duration.ofMinutes(5))))
                .isEqualTo(401);
        assertThat(call(new JwtMinter("example.org").mint("spiffe://example.org/ns/demo/sa/bob", List.of("orders"),
                Duration.ofMinutes(5)))).isEqualTo(401);
        assertThat(call(null)).isEqualTo(401);
    }

    @Test
    @DisplayName("the decoded Jwt exposes sub and exp as Spring expects")
    void decodedClaims() {
        Jwt jwt = this.decoder.decode(this.identity.minter().mint("spiffe://example.org/ns/demo/sa/bob",
                List.of("orders"), Duration.ofMinutes(5)));
        assertThat(jwt.getSubject()).isEqualTo("spiffe://example.org/ns/demo/sa/bob");
        assertThat(jwt.getExpiresAt()).isAfter(Instant.now());
        assertThat(jwt.getAudience()).containsExactly("orders");
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class App {

        @Bean(destroyMethod = "close")
        TestIdentitySource spiffeIdentitySource() {
            return new TestIdentitySource(TestPki.forTrustDomain("example.org"), "spiffe://example.org/ns/demo/sa/api");
        }

        @RestController
        static class Api {

            @GetMapping("/api/whoami")
            String whoami(@AuthenticationPrincipal Jwt jwt) {
                return jwt.getSubject();
            }
        }
    }
}
