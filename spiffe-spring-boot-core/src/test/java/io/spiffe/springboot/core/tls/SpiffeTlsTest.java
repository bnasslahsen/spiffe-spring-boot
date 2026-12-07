package io.spiffe.springboot.core.tls;

import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeTrustManager;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests java-spiffe's trust manager with {@link SpiffeIdMatcher} as its verifier: valid SVIDs pass; foreign, forged,
 * disallowed and expired ones fail; a real handshake follows rotation.
 *
 * @author bnasslahsen
 */
class SpiffeTlsTest {

    private static final String ALICE = "spiffe://example.org/ns/demo/sa/alice";

    private static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    private final TestPki foreign = TestPki.forTrustDomain("evil.org");

    private Verifier trusting(X509BundleSet bundles, SpiffeIdMatcher matcher) {
        SpiffeTrustManager trustManager = new SpiffeTrustManager(bundles, matcher);
        return chain -> trustManager.checkClientTrusted(chain, "EC");
    }

    @FunctionalInterface
    private interface Verifier {
        void verify(X509Certificate[] chain) throws CertificateException;
    }

    @Test
    @DisplayName("accepts an SVID from a trusted bundle")
    void accepts() throws Exception {
        X509Snapshot own = this.pki.snapshot(BOB);
        X509Certificate[] alice = this.pki.issue(ALICE).chain();
        assertThatCode(() -> trusting(own.bundles(), SpiffeIdMatcher.any()).verify(alice)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("rejects a chain from a trust domain with no bundle")
    void rejectsForeignTrustDomain() {
        X509Snapshot own = this.pki.snapshot(BOB);
        X509Certificate[] mallory = this.foreign.issue("spiffe://evil.org/mallory").chain();
        assertThatThrownBy(() -> trusting(own.bundles(), SpiffeIdMatcher.any()).verify(mallory))
                .isInstanceOf(CertificateException.class).hasMessageContaining("evil.org");
    }

    @Test
    @DisplayName("rejects a chain whose URI SAN claims our trust domain but is signed by another CA")
    void rejectsForgedTrustDomain() {
        X509Snapshot own = this.pki.snapshot(BOB);
        X509Certificate[] forged = TestPki.forTrustDomain("example.org").issue(ALICE).chain();
        assertThatThrownBy(() -> trusting(own.bundles(), SpiffeIdMatcher.any()).verify(forged))
                .isInstanceOf(CertificateException.class);
    }

    @Test
    @DisplayName("rejects a valid SVID whose SPIFFE ID is not allowed")
    void rejectsDisallowedId() {
        X509Snapshot own = this.pki.snapshot(BOB);
        X509Certificate[] alice = this.pki.issue(ALICE).chain();
        assertThatThrownBy(() -> trusting(own.bundles(), SpiffeIdMatcher.of(BOB)).verify(alice))
                .isInstanceOf(CertificateException.class).hasMessageContaining("not one of");
    }

    @Test
    @DisplayName("rejects an expired SVID and a certificate with no URI SAN")
    void rejectsExpiredAndNonSvid() {
        X509Snapshot own = this.pki.snapshot(BOB);
        Instant past = Instant.now().minus(Duration.ofDays(2));
        X509Certificate[] expired = this.pki.issue(ALICE, past, past.plus(Duration.ofHours(1))).chain();
        assertThatThrownBy(() -> trusting(own.bundles(), SpiffeIdMatcher.any()).verify(expired))
                .isInstanceOf(CertificateException.class);
        X509Certificate[] plain = this.pki.issueWithoutUriSan().chain();
        assertThatThrownBy(() -> trusting(own.bundles(), SpiffeIdMatcher.any()).verify(plain))
                .isInstanceOf(CertificateException.class);
    }

    @Test
    @DisplayName("a real mTLS handshake succeeds with no DNS SAN, the server learns the client's ID, and rotation needs no new SSLContext")
    void mutualTlsHandshakeAndRotation() throws Exception {
        AtomicReference<X509Snapshot> server = new AtomicReference<>(this.pki.snapshot(ALICE));
        AtomicReference<X509Snapshot> client = new AtomicReference<>(this.pki.snapshot(BOB));
        SSLContext serverContext = context(server, SpiffeIdMatcher.of(BOB));
        SSLContext clientContext = context(client, SpiffeIdMatcher.of(ALICE));

        try (SSLServerSocket listener = (SSLServerSocket) serverContext.getServerSocketFactory().createServerSocket(0, 5,
                InetAddress.getLoopbackAddress())) {
            listener.setNeedClientAuth(true);
            X509Certificate firstServerCert = handshake(listener, clientContext);
            assertThat(SpiffeCertificates.spiffeId(firstServerCert)).contains(SpiffeId.parse(ALICE));

            server.set(this.pki.snapshot(ALICE));
            X509Certificate rotatedServerCert = handshake(listener, clientContext);
            assertThat(rotatedServerCert.getSerialNumber()).isNotEqualTo(firstServerCert.getSerialNumber())
                    .isEqualTo(server.get().leaf().getSerialNumber());
        }
    }

    private SSLContext context(AtomicReference<X509Snapshot> snapshot, SpiffeIdMatcher allowed) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new javax.net.ssl.KeyManager[] { new SpiffeKeyManager(() -> snapshot.get().svid()) },
                new javax.net.ssl.TrustManager[] { new SpiffeTrustManager(
                        trustDomain -> snapshot.get().bundles().getBundleForTrustDomain(trustDomain), allowed) }, null);
        return context;
    }

    private X509Certificate handshake(SSLServerSocket listener, SSLContext clientContext) throws Exception {
        CompletableFuture<SpiffeId> serverSide = CompletableFuture.supplyAsync(() -> {
            try (SSLSocket accepted = (SSLSocket) listener.accept()) {
                InputStream in = accepted.getInputStream();
                in.read();
                OutputStream out = accepted.getOutputStream();
                out.write(1);
                out.flush();
                return SpiffeCertificates.spiffeId((X509Certificate) accepted.getSession().getPeerCertificates()[0])
                        .orElseThrow();
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        });
        try (SSLSocket socket = (SSLSocket) clientContext.getSocketFactory().createSocket(InetAddress.getLoopbackAddress(),
                listener.getLocalPort())) {
            SSLParameters params = socket.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            params.setServerNames(java.util.List.of(new SNIHostName("does-not-match.example")));
            socket.setSSLParameters(params);
            socket.getOutputStream().write(1);
            socket.getOutputStream().flush();
            socket.getInputStream().read();
            assertThat(serverSide.get(5, TimeUnit.SECONDS)).isEqualTo(SpiffeId.parse(BOB));
            X509Certificate peer = (X509Certificate) socket.getSession().getPeerCertificates()[0];
            // Otherwise the next handshake resumes this session and never looks at the rotated certificate.
            socket.getSession().invalidate();
            return peer;
        }
    }
}
