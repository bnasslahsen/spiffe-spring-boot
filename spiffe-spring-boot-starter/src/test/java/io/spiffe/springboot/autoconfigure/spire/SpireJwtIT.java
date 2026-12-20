package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.springboot.core.workloadapi.WorkloadApiIdentitySource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * JWT-SVIDs fetched from a real SPIRE agent and validated against the agent's JWT bundles.
 *
 * @author bnasslahsen
 */
@EnabledOnOs(OS.LINUX)
@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest(classes = SpireTestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=servlet", "spiffe.jwt.resource-server.audiences=orders",
                "spiffe.jwt.resource-server.allowed-ids=" + SpireEnvironment.CLIENT_ID })
class SpireJwtIT {

    private static WorkloadApiIdentitySource client;

    private static WorkloadApiIdentitySource intruder;

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void workloadApi(DynamicPropertyRegistry registry) {
        SpireTestApplication.workloadApi(registry, SpireEnvironment.SERVER);
    }

    @BeforeAll
    static void connectClients() {
        client = SpireEnvironment.get().connect(SpireEnvironment.CLIENT);
        intruder = SpireEnvironment.get().connect(SpireEnvironment.INTRUDER);
    }

    @AfterAll
    static void closeClients() {
        client.close();
        intruder.close();
    }

    @Test
    @DisplayName("a JWT-SVID for the server's audience is accepted, and its subject is the caller")
    void acceptsJwtSvid() throws Exception {
        HttpResponse<String> response = call(client.fetchJwtSvid("orders").getToken());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(SpireEnvironment.CLIENT_ID);
    }

    @Test
    @DisplayName("a JWT-SVID for another audience, from a caller not allowed, or no token at all is 401")
    void rejects() throws Exception {
        assertThat(call(client.fetchJwtSvid("billing").getToken()).statusCode()).isEqualTo(401);
        assertThat(call(intruder.fetchJwtSvid("orders").getToken()).statusCode()).isEqualTo(401);
        assertThat(call(null).statusCode()).isEqualTo(401);
    }

    private HttpResponse<String> call(String token) throws Exception {
        URI uri = URI.create("http://localhost:" + this.port + "/api/whoami");
        HttpRequest.Builder request = HttpRequest.newBuilder(uri);
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
