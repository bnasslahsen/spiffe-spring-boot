package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.springboot.autoconfigure.it.MtlsTestApplication;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * JWT-SVIDs fetched from a real SPIRE agent and validated against the agent's JWT bundles.
 */
@Testcontainers(disabledWithoutDocker = true)
class SpireJwtIT {

    private static SpireApp server;

    private static SpireApp client;

    @BeforeAll
    static void start() {
        server = SpireEnvironment.get().startApp(SpireEnvironment.SERVER, "spring.main.web-application-type=servlet",
                "spiffe.jwt.resource-server.audiences=orders",
                "spiffe.jwt.resource-server.allowed-ids=" + SpireEnvironment.CLIENT_ID);
        // The caller is a workload too: its JWT-SVIDs come from the agent through its own identity source.
        client = SpireEnvironment.get().startApp(SpireEnvironment.CLIENT, "spring.main.web-application-type=servlet",
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES);
    }

    @AfterAll
    static void stop() {
        if (client != null) {
            client.close();
        }
        if (server != null) {
            server.close();
        }
    }

    @Test
    @DisplayName("a JWT-SVID for the server's audience is accepted, and its subject is the caller")
    void acceptsJwtSvid() throws Exception {
        String token = client.management("spire/jwt/orders");
        // The server's JWT bundles arrive on their own watch, after the first X.509 SVID that startup waits for.
        await().atMost(Duration.ofSeconds(30)).until(() -> call(token).statusCode() == 200);
        HttpResponse<String> response = call(token);
        assertThat(response.statusCode()).as(response.headers().firstValue("WWW-Authenticate").orElse(""))
                .isEqualTo(200);
        assertThat(response.body()).isEqualTo(SpireEnvironment.CLIENT_ID);
    }

    @Test
    @DisplayName("a JWT-SVID for another audience, from a caller not allowed, or no token at all is 401")
    void rejects() throws Exception {
        assertThat(call(client.management("spire/jwt/billing")).statusCode()).isEqualTo(401);
        assertThat(call(SpireEnvironment.get().mintJwt(SpireEnvironment.INTRUDER_ID, "orders")).statusCode())
                .isEqualTo(401);
        assertThat(call(null).statusCode()).isEqualTo(401);
    }

    private static HttpResponse<String> call(String token) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(server.url("http", "/api/whoami")));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
