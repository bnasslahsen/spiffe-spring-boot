package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.autoconfigure.it.MtlsTestApplication;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.math.BigInteger;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * A server whose short-lived SVID the SPIRE agent rotates keeps serving, with the new SVID and the same allow-list.
 */
@Testcontainers(disabledWithoutDocker = true)
class SpireRotationIT {

    private static SpireApp server;

    private static SpireMintedIdentity client;

    private static SpireMintedIdentity intruder;

    @BeforeAll
    static void start() {
        client = SpireEnvironment.get().mint(SpireEnvironment.CLIENT_ID);
        intruder = SpireEnvironment.get().mint(SpireEnvironment.INTRUDER_ID);
        server = SpireEnvironment.get().startApp(SpireEnvironment.ROTATING, "spring.main.web-application-type=servlet",
                "server.ssl.bundle=spiffe", "server.ssl.client-auth=need", AbstractSpireMtlsIT.SSL_ALLOWED_IDS,
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES);
    }

    @AfterAll
    static void stop() {
        if (server != null) {
            server.close();
        }
        client.close();
        intruder.close();
    }

    @Test
    @DisplayName("after the agent rotates the server's SVID, handshakes present the new one and the allow-list holds")
    void rotation() throws Exception {
        String url = server.url("https", "/hello");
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
