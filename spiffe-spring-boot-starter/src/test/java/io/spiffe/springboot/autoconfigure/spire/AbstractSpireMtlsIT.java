package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.autoconfigure.it.MtlsTestApplication;
import io.spiffe.springboot.core.tls.SpiffeCertificates;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * mTLS on a server whose SVID comes from a real SPIRE agent, run against each embedded server.
 */
@Testcontainers(disabledWithoutDocker = true)
abstract class AbstractSpireMtlsIT {

    static final String SSL_ALLOWED_IDS = "spiffe.ssl.allowed-ids=" + SpireEnvironment.CLIENT_ID;

    private static SpireApp server;

    private static SpireMintedIdentity client;

    private static SpireMintedIdentity intruder;

    @BeforeAll
    static void mintCallers() {
        client = SpireEnvironment.get().mint(SpireEnvironment.CLIENT_ID);
        intruder = SpireEnvironment.get().mint(SpireEnvironment.INTRUDER_ID);
    }

    // Called by each subclass's @BeforeAll, which runs after this class's.
    static void startServer(String webApplicationType) {
        server = SpireEnvironment.get().startApp(SpireEnvironment.SERVER,
                "spring.main.web-application-type=" + webApplicationType, "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", SSL_ALLOWED_IDS, MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES);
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
    @DisplayName("a caller on spiffe.ssl.allowed-ids gets through, sees the server's SPIFFE ID and is seen by its own")
    void allowedCaller() throws Exception {
        var result = new MtlsClientAccess(client).get(server.url("https", "/hello"));
        assertThat(result.status()).isEqualTo(200);
        assertThat(result.body()).isEqualTo(SpireEnvironment.CLIENT_ID);
        assertThat(SpiffeCertificates.spiffeId(result.serverCertificate()))
                .contains(SpiffeId.parse(SpireEnvironment.SERVER_ID));
    }

    @Test
    @DisplayName("an SVID from the same SPIRE server that is not on spiffe.ssl.allowed-ids is refused at the handshake")
    void callerNotOnTheList() {
        assertThatThrownBy(() -> new MtlsClientAccess(intruder).get(server.url("https", "/hello")))
                .isInstanceOf(Exception.class);
    }

    @Test
    @DisplayName("a client without an SVID cannot complete the handshake")
    void noClientCertificate() {
        assertThatThrownBy(() -> new MtlsClientAccess(client).getWithoutCertificate(server.url("https", "/hello")))
                .isInstanceOf(Exception.class);
    }
}
