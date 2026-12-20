package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.autoconfigure.it.MtlsTestApplication;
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

import java.math.BigInteger;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * A server whose short-lived SVID the SPIRE agent rotates keeps serving, with the new SVID and the same allow-list.
 *
 * @author bnasslahsen
 */
@EnabledOnOs(OS.LINUX)
@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest(classes = SpireTestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=servlet", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", AbstractSpireMtlsIT.SSL_ALLOWED_IDS,
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class SpireRotationIT {

    private static WorkloadApiIdentitySource client;

    private static WorkloadApiIdentitySource intruder;

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void workloadApi(DynamicPropertyRegistry registry) {
        SpireTestApplication.workloadApi(registry, SpireEnvironment.ROTATING);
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
    @DisplayName("after the agent rotates the server's SVID, handshakes present the new one and the allow-list holds")
    void rotation() throws Exception {
        String url = "https://localhost:" + this.port + "/hello";
        BigInteger first = serverSerial(url);

        await().atMost(Duration.ofSeconds(4L * SpireEnvironment.ROTATING_TTL_SECONDS))
                .pollInterval(Duration.ofSeconds(2)).until(() -> !serverSerial(url).equals(first));

        var after = new MtlsClientAccess(client).get(url);
        assertThat(after.status()).isEqualTo(200);
        assertThat(after.serverCertificate().getSerialNumber()).isNotEqualTo(first);
        assertThatThrownBy(() -> new MtlsClientAccess(intruder).get(url)).isInstanceOf(Exception.class);
    }

    // A new client per call, so each call is a full handshake that shows the server's current certificate.
    private static BigInteger serverSerial(String url) throws Exception {
        return new MtlsClientAccess(client).get(url).serverCertificate().getSerialNumber();
    }
}
