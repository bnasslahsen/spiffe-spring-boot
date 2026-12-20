package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.core.tls.SpiffeCertificates;
import io.spiffe.springboot.core.workloadapi.WorkloadApiIdentitySource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * mTLS between workloads attested by a real SPIRE agent, run against each embedded server.
 */
// @EnabledOnOs is not inherited: each subclass repeats it.
@EnabledOnOs(OS.LINUX)
@Testcontainers(disabledWithoutDocker = true)
abstract class AbstractSpireMtlsIT {

    static final String SSL_ALLOWED_IDS = "spiffe.ssl.allowed-ids=" + SpireEnvironment.CLIENT_ID;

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

    String url(String path) {
        return "https://localhost:" + this.port + path;
    }

    @Test
    @DisplayName("a caller on spiffe.ssl.allowed-ids gets through, sees the server's SPIFFE ID and is seen by its own")
    void allowedCaller() throws Exception {
        var result = new MtlsClientAccess(client).get(url("/hello"));
        assertThat(result.status()).isEqualTo(200);
        assertThat(result.body()).isEqualTo(SpireEnvironment.CLIENT_ID);
        assertThat(SpiffeCertificates.spiffeId(result.serverCertificate()))
                .contains(SpiffeId.parse(SpireEnvironment.SERVER_ID));
    }

    @Test
    @DisplayName("an SVID from the same SPIRE server that is not on spiffe.ssl.allowed-ids is refused at the handshake")
    void callerNotOnTheList() {
        assertThatThrownBy(() -> new MtlsClientAccess(intruder).get(url("/hello"))).isInstanceOf(Exception.class);
    }

    @Test
    @DisplayName("a client without an SVID cannot complete the handshake")
    void noClientCertificate() {
        assertThatThrownBy(() -> new MtlsClientAccess(client).getWithoutCertificate(url("/hello")))
                .isInstanceOf(Exception.class);
    }
}
