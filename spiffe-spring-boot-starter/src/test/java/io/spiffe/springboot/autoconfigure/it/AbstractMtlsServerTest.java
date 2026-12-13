package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeTrustManager;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.web.SpiffePeer;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.tls.SpiffeCertificates;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.test.TestIdentitySource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * The same mTLS scenarios run against Tomcat, Jetty and Reactor Netty.
 *
 * @author bnasslahsen
 */
abstract class AbstractMtlsServerTest {

    static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    static final String CAROL = "spiffe://example.org/ns/demo/sa/carol";

    static final String DAVE = "spiffe://example.org/ns/demo/sa/dave";

    /** The SSL bundle's own allow-list: bob and carol pass the handshake, dave does not. */
    static final String SSL_ALLOWED_IDS = "spiffe.ssl.allowed-ids=" + BOB + "," + CAROL;

    @LocalServerPort
    int port;

    @Autowired
    TestIdentitySource serverIdentity;

    final io.spiffe.springboot.autoconfigure.MtlsClientAccess bob = new io.spiffe.springboot.autoconfigure.MtlsClientAccess(
            new TestIdentitySource(MtlsTestApplication.PKI, BOB));

    final io.spiffe.springboot.autoconfigure.MtlsClientAccess carol = new io.spiffe.springboot.autoconfigure.MtlsClientAccess(
            new TestIdentitySource(MtlsTestApplication.PKI, CAROL));

    final io.spiffe.springboot.autoconfigure.MtlsClientAccess dave = new io.spiffe.springboot.autoconfigure.MtlsClientAccess(
            new TestIdentitySource(MtlsTestApplication.PKI, DAVE));

    /** The protocol the JDK client, which offers HTTP/2 through ALPN, ends up with. */
    HttpClient.Version expectedVersion() {
        return HttpClient.Version.HTTP_1_1;
    }

    String url(String path) {
        return "https://localhost:" + this.port + path;
    }

    @Test
    @DisplayName("server.ssl.bundle=spiffe serves the SVID, needs no DNS SAN, and @SpiffePeer sees the caller")
    void mtlsWithPeerId() throws Exception {
        var result = this.bob.get(url("/hello"));
        assertThat(result.status()).isEqualTo(200);
        assertThat(result.body()).isEqualTo(BOB);
        assertThat(result.version()).isEqualTo(expectedVersion());
        assertThat(SpiffeCertificates.spiffeId(result.serverCertificate()))
                .contains(SpiffeId.parse(MtlsTestApplication.SERVER_ID));
    }

    @Test
    @DisplayName("spiffe.mtls.server.allowed-ids refuses a valid SVID that is not on the list")
    void disallowedCaller() throws Exception {
        assertThat(this.carol.get(url("/hello")).status()).isEqualTo(403);
    }

    @Test
    @DisplayName("spiffe.ssl.allowed-ids refuses a valid SVID that is not on the bundle's list at the handshake")
    void bundleAllowListAppliesAtHandshake() {
        // dave chains to the trust bundle, so only a SPIFFE-aware trust manager can refuse him before any HTTP exchange.
        assertThatThrownBy(() -> this.dave.get(url("/hello"))).isInstanceOf(Exception.class);
    }

    @Test
    @DisplayName("a client with no SVID cannot complete the handshake when client-auth=need")
    void noClientCertificate() {
        assertThatThrownBy(() -> this.bob.getWithoutCertificate(url("/hello"))).isInstanceOf(Exception.class);
    }

    @Test
    @DisplayName("after a rotation the handshake still refuses a caller that is not on spiffe.ssl.allowed-ids")
    void allowListSurvivesRotation() throws Exception {
        X509Snapshot rotated = this.serverIdentity.rotate();
        await().atMost(Duration.ofSeconds(10)).pollInterval(Duration.ofMillis(200)).untilAsserted(() -> assertThat(
                this.bob.get(url("/hello")).serverCertificate().getSerialNumber())
                .isEqualTo(rotated.leaf().getSerialNumber()));

        assertThatThrownBy(() -> this.dave.get(url("/hello"))).isInstanceOf(Exception.class);
    }

    @Test
    @DisplayName("SVID rotation reaches the running server with no restart")
    void rotationWithoutRestart() throws Exception {
        BigInteger before = this.bob.get(url("/hello")).serverCertificate().getSerialNumber();
        X509Snapshot rotated = this.serverIdentity.rotate();
        await().atMost(Duration.ofSeconds(10)).pollInterval(Duration.ofMillis(200)).untilAsserted(() -> assertThat(
                this.bob.get(url("/hello")).serverCertificate().getSerialNumber())
                .isEqualTo(rotated.leaf().getSerialNumber()).isNotEqualTo(before));
    }

    @Test
    @DisplayName("a resumed TLS session is refused once the caller's SVID has expired")
    void resumedSessionIsValidatedAgain() throws Exception {
        Instant notAfter = Instant.now().plusSeconds(3);
        X509Svid svid = MtlsTestApplication.PKI.issue(BOB, Instant.now().minus(Duration.ofHours(1)), notAfter)
                .toX509Svid();
        // One context for both calls, so the second connection resumes the first one's session.
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[] { new SpiffeKeyManager(() -> svid) },
                new TrustManager[] { new SpiffeTrustManager(this.serverIdentity, SpiffeIdMatcher.any()) }, null);
        assertThat(status(context)).isEqualTo(200);

        await().atMost(Duration.ofSeconds(10)).until(() -> Instant.now().isAfter(notAfter.plusMillis(500)));

        // A full handshake refuses the expired SVID too, so a 200 here could only come from an unchecked resumption.
        assertThatThrownBy(() -> status(context)).isInstanceOf(IOException.class);
    }

    private int status(SSLContext context) throws Exception {
        HttpClient client = HttpClient.newBuilder().sslContext(context).connectTimeout(Duration.ofSeconds(5)).build();
        return client.send(HttpRequest.newBuilder(URI.create(url("/hello"))).GET().build(),
                HttpResponse.BodyHandlers.discarding()).statusCode();
    }
}
