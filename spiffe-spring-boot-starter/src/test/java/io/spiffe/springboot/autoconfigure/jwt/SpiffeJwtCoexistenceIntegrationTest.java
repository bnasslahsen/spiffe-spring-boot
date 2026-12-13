package io.spiffe.springboot.autoconfigure.jwt;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The retrofit case end to end: an application whose resource server is configured the Spring Boot way, for an
 * identity provider, adds the starter and one property, and then accepts JWT-SVIDs as well.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = SpiffeJwtCoexistenceIntegrationTest.App.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=servlet", "spiffe.jwt.resource-server.audiences=orders" })
class SpiffeJwtCoexistenceIntegrationTest {

    static final KeyPair IDP = SpiffeJwtCoexistenceTest.rsa();

    @TempDir
    static Path keys;

    @DynamicPropertySource
    static void identityProvider(DynamicPropertyRegistry registry) throws Exception {
        Path publicKey = keys.resolve("idp.pem");
        Files.writeString(publicKey, "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(IDP.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----\n");
        // What the application already had before it added the starter.
        registry.add("spring.security.oauth2.resourceserver.jwt.public-key-location", () -> "file:" + publicKey);
    }

    @LocalServerPort
    int port;

    @Autowired
    TestIdentitySource identity;

    @Autowired
    JwtDecoder decoder;

    private HttpResponse<String> call(String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + this.port + "/api/whoami"))
                .header("Authorization", "Bearer " + token).build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
    }

    @Test
    @DisplayName("the identity provider's tokens still work, and JWT-SVIDs now work too, on the same endpoint")
    void bothAccepted() throws Exception {
        assertThat(this.decoder).isInstanceOf(SpiffeRoutingJwtDecoder.class);

        HttpResponse<String> user = call(SpiffeJwtCoexistenceTest.userToken("alice", IDP));
        assertThat(user.statusCode()).isEqualTo(200);
        assertThat(user.body()).isEqualTo("alice");

        HttpResponse<String> workload = call(this.identity.minter().mint("spiffe://example.org/ns/demo/sa/bob",
                List.of("orders"), Duration.ofMinutes(5)));
        assertThat(workload.statusCode()).isEqualTo(200);
        assertThat(workload.body()).isEqualTo("spiffe://example.org/ns/demo/sa/bob");
    }

    @Test
    @DisplayName("a forged user token, a JWT-SVID for another audience and a user token claiming a SPIFFE ID are all 401")
    void rejected() throws Exception {
        assertThat(call(SpiffeJwtCoexistenceTest.userToken("alice", SpiffeJwtCoexistenceTest.rsa())).statusCode())
                .isEqualTo(401);
        assertThat(call(this.identity.minter().mint("spiffe://example.org/ns/demo/sa/bob", List.of("billing"),
                Duration.ofMinutes(5))).statusCode()).isEqualTo(401);
        assertThat(call(SpiffeJwtCoexistenceTest.userToken("spiffe://example.org/ns/demo/sa/bob", IDP)).statusCode())
                .isEqualTo(401);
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
