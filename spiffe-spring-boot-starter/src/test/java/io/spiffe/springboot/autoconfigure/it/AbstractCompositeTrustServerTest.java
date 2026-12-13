package io.spiffe.springboot.autoconfigure.it;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Duration;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;

import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeTrustManager;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * A server in the middle of a migration: {@code spiffe.ssl.additional-trust-bundle} names the certificate authority
 * its callers used before SPIFFE, so callers are accepted with an X.509-SVID or with a certificate of that authority.
 *
 * @author bnasslahsen
 */
abstract class AbstractCompositeTrustServerTest {

    static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    static final String CAROL = "spiffe://example.org/ns/demo/sa/carol";

    /** Callers with an X.509-SVID must be bob; callers of the legacy authority are accepted as they were. */
    static final String SSL_ALLOWED_IDS = "spiffe.ssl.allowed-ids=" + BOB;

    static final String ADDITIONAL_TRUST = "spiffe.ssl.additional-trust-bundle=legacy";

    /** The certificate authority the callers used before SPIFFE. */
    static final TestPki LEGACY = TestPki.forTrustDomain("legacy.example");

    static final TestPki UNKNOWN = TestPki.forTrustDomain("unknown.example");

    private static final char[] PASSWORD = "test".toCharArray();

    @LocalServerPort
    int port;

    @Autowired
    TestIdentitySource serverIdentity;

    @DynamicPropertySource
    static void legacyAuthority(DynamicPropertyRegistry registry) {
        // An ordinary Spring Boot SSL bundle that holds the legacy authority's certificate.
        registry.add("spring.ssl.bundle.pem.legacy.truststore.certificate", LEGACY::caPem);
    }

    @Test
    @DisplayName("a caller with an allowed X.509-SVID is accepted, and one that is not allowed fails the handshake")
    void svidCallers() throws Exception {
        HttpResponse<String> bob = call(svid(BOB), "/hello");

        assertThat(bob.statusCode()).isEqualTo(200);
        assertThat(bob.body()).isEqualTo(BOB);
        assertThatThrownBy(() -> call(svid(CAROL), "/hello")).isInstanceOf(IOException.class);
    }

    @Test
    @DisplayName("a caller with a certificate of the legacy authority is accepted, without a SPIFFE ID")
    void legacyCaller() throws Exception {
        HttpResponse<String> response = call(key(LEGACY.issueForHost("batch-17")), "/actuator-like/ping");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("pong");
    }

    @Test
    @DisplayName("an unknown authority fails the handshake, and so does a SPIFFE ID issued by the legacy authority")
    void othersAreRefused() {
        assertThatThrownBy(() -> call(key(UNKNOWN.issueForHost("batch-17")), "/actuator-like/ping"))
                .isInstanceOf(IOException.class);
        assertThatThrownBy(() -> call(key(LEGACY.issue(BOB)), "/hello")).isInstanceOf(IOException.class);
    }

    @Test
    @DisplayName("SVID rotation reaches the running server, which still accepts both kinds of callers")
    void rotation() throws Exception {
        BigInteger before = serverCertificate(call(svid(BOB), "/hello")).getSerialNumber();
        X509Snapshot rotated = this.serverIdentity.rotate();

        await().atMost(Duration.ofSeconds(10)).pollInterval(Duration.ofMillis(200)).untilAsserted(() -> assertThat(
                serverCertificate(call(svid(BOB), "/hello")).getSerialNumber())
                .isEqualTo(rotated.leaf().getSerialNumber()).isNotEqualTo(before));
        assertThat(call(key(LEGACY.issueForHost("batch-17")), "/actuator-like/ping").statusCode()).isEqualTo(200);
        assertThatThrownBy(() -> call(svid(CAROL), "/hello")).isInstanceOf(IOException.class);
    }

    private static X509Certificate serverCertificate(HttpResponse<String> response) throws Exception {
        return (X509Certificate) response.sslSession().orElseThrow().getPeerCertificates()[0];
    }

    private static KeyManager svid(String spiffeId) {
        X509Snapshot snapshot = MtlsTestApplication.PKI.snapshot(spiffeId);
        return new SpiffeKeyManager(snapshot::svid);
    }

    private static KeyManager key(TestPki.Issued issued) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry("key", issued.key(), PASSWORD, issued.chain());
        KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        factory.init(store, PASSWORD);
        return factory.getKeyManagers()[0];
    }

    /** A new client per call, so every call is a new connection. */
    private HttpResponse<String> call(KeyManager key, String path) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[] { key },
                new TrustManager[] { new SpiffeTrustManager(this.serverIdentity, SpiffeIdMatcher.any()) }, null);
        HttpClient client = HttpClient.newBuilder().sslContext(context).connectTimeout(Duration.ofSeconds(5)).build();
        return client.send(HttpRequest.newBuilder(URI.create("https://localhost:" + this.port + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
