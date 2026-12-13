package io.spiffe.springboot.core.tls;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;

import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeTrustManager;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for the composite trust manager and the context that never resumes a session, over real TLS handshakes between
 * two engines. A client engine is given the host name it "connects" to, as an HTTP client does.
 *
 * @author bnasslahsen
 */
class CompositeSpiffeTrustManagerTest {

    private static final String ALICE = "spiffe://example.org/ns/demo/sa/alice";

    private static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    private static final String CAROL = "spiffe://example.org/ns/demo/sa/carol";

    private static final char[] PASSWORD = "test".toCharArray();

    /** The SPIFFE trust domain. */
    private final TestPki pki = TestPki.forTrustDomain("example.org");

    /** The certificate authority the fleet used before SPIFFE. */
    private final TestPki legacy = TestPki.forTrustDomain("legacy.example");

    /** An authority nobody trusts. */
    private final TestPki unknown = TestPki.forTrustDomain("unknown.example");

    private final AtomicInteger spiffeValidations = new AtomicInteger();

    private final X509Snapshot trust = this.pki.snapshot(ALICE);

    private final BundleSource<X509Bundle> bundles = trustDomain -> {
        this.spiffeValidations.incrementAndGet();
        return this.trust.bundles().getBundleForTrustDomain(trustDomain);
    };

    // --- a client that still calls servers without a SPIFFE ID ---

    private CompositeSpiffeTrustManager.Builder client() throws Exception {
        return CompositeSpiffeTrustManager.builder(this.bundles, SpiffeIdMatcher.of(ALICE))
                .otherServers(trusting(this.legacy));
    }

    @Test
    @DisplayName("a server with an allowed X.509-SVID is accepted, whatever host name was dialled")
    void svidServer() throws Exception {
        SSLContext client = context(svid(BOB), client().build());

        assertThatCode(() -> connect(client, server(svid(ALICE)), "anything.example", true)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("a server whose SPIFFE ID is not allowed is refused, and so is an SVID from an untrusted authority")
    void svidServerRefused() throws Exception {
        SSLContext client = context(svid(BOB), client().build());

        assertThatThrownBy(() -> connect(client, server(svid(CAROL)), "carol.example", true))
                .isInstanceOf(SSLException.class);
        KeyManager forged = key(this.unknown.issue(ALICE));
        assertThatThrownBy(() -> connect(client, server(forged), "alice.example", true)).isInstanceOf(SSLException.class);
    }

    @Test
    @DisplayName("a server without a SPIFFE ID is accepted on the other trust when its certificate matches the host name")
    void otherServer() throws Exception {
        SSLContext client = context(svid(BOB), client().build());
        KeyManager site = key(this.legacy.issueForHost("www.partner.example"));

        assertThatCode(() -> connect(client, server(site), "www.partner.example", true)).doesNotThrowAnyException();
        assertThat(this.spiffeValidations).as("no SPIFFE validation for a non-SVID certificate").hasValue(0);
    }

    @Test
    @DisplayName("a server without a SPIFFE ID is refused when its certificate is for another host or from another authority")
    void otherServerRefused() throws Exception {
        SSLContext client = context(svid(BOB), client().build());
        KeyManager wrongHost = key(this.legacy.issueForHost("www.partner.example"));
        KeyManager wrongAuthority = key(this.unknown.issueForHost("www.partner.example"));

        assertThatThrownBy(() -> connect(client, server(wrongHost), "payments.internal", true))
                .isInstanceOf(SSLException.class).hasStackTraceContaining("payments.internal");
        assertThatThrownBy(() -> connect(client, server(wrongAuthority), "www.partner.example", true))
                .isInstanceOf(SSLException.class);
    }

    @Test
    @DisplayName("a server without a SPIFFE ID is refused when the connection does not verify host names")
    void otherServerNeedsHostNameVerification() throws Exception {
        SSLContext client = context(svid(BOB), client().build());
        KeyManager site = key(this.legacy.issueForHost("www.partner.example"));

        assertThatThrownBy(() -> connect(client, server(site), "www.partner.example", false))
                .isInstanceOf(SSLException.class).hasStackTraceContaining("does not verify host names");
    }

    @Test
    @DisplayName("a certificate that claims a SPIFFE ID is never accepted on the other trust")
    void noDowngrade() throws Exception {
        SSLContext client = context(svid(BOB), client().build());
        // Issued by the authority the fallback trusts, and claiming to be alice.
        KeyManager claimsAlice = key(this.legacy.issue(ALICE));

        assertThatThrownBy(() -> connect(client, server(claimsAlice), "alice.example", true))
                .isInstanceOf(SSLException.class);
    }

    @Test
    @DisplayName("without another trust, a server without a SPIFFE ID is refused as before")
    void spiffeOnlyByDefault() throws Exception {
        SSLContext client = context(svid(BOB),
                CompositeSpiffeTrustManager.builder(this.bundles, SpiffeIdMatcher.of(ALICE)).build());
        KeyManager site = key(this.legacy.issueForHost("www.partner.example"));

        assertThatThrownBy(() -> connect(client, server(site), "www.partner.example", true))
                .isInstanceOf(SSLException.class);
        assertThatCode(() -> connect(client, server(svid(ALICE)), "alice.example", true)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("a host rule requires that host to present an X.509-SVID with the given ID, and replaces the general list")
    void hostRules() throws Exception {
        SSLContext client = context(svid(CAROL), client()
                .host("Payments.Internal", SpiffeIdMatcher.of(BOB))
                .host("*.mesh.internal", SpiffeIdMatcher.of(CAROL))
                .build());
        KeyManager legacyPayments = key(this.legacy.issueForHost("payments.internal"));

        assertThatCode(() -> connect(client, server(svid(BOB)), "payments.internal", true)).doesNotThrowAnyException();
        assertThatThrownBy(() -> connect(client, server(svid(ALICE)), "payments.internal", true))
                .as("alice is allowed in general, but not as payments.internal").isInstanceOf(SSLException.class);
        assertThatThrownBy(() -> connect(client, server(legacyPayments), "payments.internal", true))
                .as("a valid certificate for the host name is not enough").isInstanceOf(SSLException.class)
                .hasStackTraceContaining("must present an X.509-SVID");

        assertThatCode(() -> connect(client, server(svid(CAROL)), "orders.mesh.internal", true))
                .doesNotThrowAnyException();
        assertThatThrownBy(() -> connect(client, server(svid(ALICE)), "orders.mesh.internal", true))
                .isInstanceOf(SSLException.class);
        assertThatThrownBy(() -> connect(client, server(svid(CAROL)), "mesh.internal", true))
                .as("the wildcard covers names below the domain, not the domain").isInstanceOf(SSLException.class);
        assertThatCode(() -> connect(client, server(svid(ALICE)), "elsewhere.example", true))
                .as("other hosts follow the general list").doesNotThrowAnyException();
    }

    // --- a server whose callers have not all moved to SPIFFE ---

    private SSLContext migratingServer() throws Exception {
        X509ExtendedTrustManager legacyClients = trusting(this.legacy);
        return context(svid(ALICE), CompositeSpiffeTrustManager.builder(this.bundles, SpiffeIdMatcher.of(BOB))
                .otherClients(() -> legacyClients).build());
    }

    @Test
    @DisplayName("a server accepts clients with an allowed X.509-SVID and clients of the other authority")
    void otherClients() throws Exception {
        SSLContext server = migratingServer();
        TrustManager alice = new SpiffeTrustManager(this.bundles, SpiffeIdMatcher.of(ALICE));

        assertThatCode(() -> connect(context(svid(BOB), alice), server, "alice.example", true))
                .doesNotThrowAnyException();
        assertThatCode(() -> connect(context(key(this.legacy.issueForHost("batch-17")), alice), server, "alice.example",
                true)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("a server refuses a SPIFFE ID that is not allowed, an unknown authority, and a forged SPIFFE ID")
    void otherClientsRefused() throws Exception {
        SSLContext server = migratingServer();
        TrustManager alice = new SpiffeTrustManager(this.bundles, SpiffeIdMatcher.of(ALICE));

        assertThatThrownBy(() -> connect(context(svid(CAROL), alice), server, "alice.example", true))
                .isInstanceOf(SSLException.class);
        assertThatThrownBy(() -> connect(context(key(this.unknown.issueForHost("batch-17")), alice), server,
                "alice.example", true)).isInstanceOf(SSLException.class);
        assertThatThrownBy(() -> connect(context(key(this.legacy.issue(BOB)), alice), server, "alice.example", true))
                .as("the other authority cannot issue SPIFFE IDs").isInstanceOf(SSLException.class);
    }

    @Test
    @DisplayName("the accepted issuers a server advertises include the other authority's")
    void acceptedIssuers() throws Exception {
        X509ExtendedTrustManager legacyClients = trusting(this.legacy);
        CompositeSpiffeTrustManager manager = CompositeSpiffeTrustManager
                .builder(this.bundles, SpiffeIdMatcher.any()).otherClients(() -> legacyClients).build();

        assertThat(manager.getAcceptedIssuers()).contains(this.legacy.ca());
    }

    @Test
    @DisplayName("the JVM default trust manager is available as the trust for other servers")
    void systemTrust() {
        assertThat(CompositeSpiffeTrustManager.systemTrust().getAcceptedIssuers()).isNotEmpty();
    }

    // --- without a connection, and other entry points ---

    @Test
    @DisplayName("without a connection there is no host name to verify: only an X.509-SVID is accepted as a server")
    void withoutAConnection() throws Exception {
        CompositeSpiffeTrustManager manager = client().build();

        assertThatCode(() -> manager.checkServerTrusted(this.pki.issue(ALICE).chain(), "ECDHE_ECDSA"))
                .doesNotThrowAnyException();
        assertThatThrownBy(() -> manager.checkServerTrusted(this.legacy.issueForHost("www.partner.example").chain(),
                "ECDHE_ECDSA")).isInstanceOf(CertificateException.class)
                .hasMessageContaining("does not verify host names");
        assertThatThrownBy(() -> manager.checkServerTrusted(new X509Certificate[0], "ECDHE_ECDSA"))
                .isInstanceOf(CertificateException.class).hasMessageContaining("no certificate");
        assertThatThrownBy(() -> manager.checkServerTrusted(null, "ECDHE_ECDSA"))
                .isInstanceOf(CertificateException.class);
    }

    @Test
    @DisplayName("without a connection, clients are still checked on the right trust")
    void clientsWithoutAConnection() throws Exception {
        X509ExtendedTrustManager legacyClients = trusting(this.legacy);
        CompositeSpiffeTrustManager manager = CompositeSpiffeTrustManager
                .builder(this.bundles, SpiffeIdMatcher.of(BOB)).otherClients(() -> legacyClients).build();

        assertThatCode(() -> manager.checkClientTrusted(this.pki.issue(BOB).chain(), "EC")).doesNotThrowAnyException();
        assertThatCode(() -> manager.checkClientTrusted(this.legacy.issueForHost("batch-17").chain(), "EC"))
                .doesNotThrowAnyException();
        assertThatThrownBy(() -> manager.checkClientTrusted(this.unknown.issueForHost("batch-17").chain(), "EC"))
                .isInstanceOf(CertificateException.class);
        assertThatThrownBy(() -> manager.checkClientTrusted(this.pki.issue(CAROL).chain(), "EC"))
                .isInstanceOf(CertificateException.class);
    }

    @Test
    @DisplayName("a host rule needs a host name, and the manager describes itself")
    void builder() throws Exception {
        assertThatThrownBy(() -> client().host(" ", SpiffeIdMatcher.any())).isInstanceOf(IllegalArgumentException.class);
        assertThat(client().host("payments.internal.", SpiffeIdMatcher.of(BOB)).build()).hasToString(
                "CompositeSpiffeTrustManager[one of [" + ALICE + "], hosts=[payments.internal], otherServers=true, "
                        + "otherClients=false]");
    }

    // --- sockets ---

    @Test
    @DisplayName("over sockets: SVID and other servers are told apart, host names are verified, and no session is resumed")
    void sockets() throws Exception {
        SSLContext client = FullHandshakeSslContext.create("TLS", svid(BOB), client().build());
        X509ExtendedTrustManager legacyClients = trusting(this.legacy);
        SSLContext spiffeServer = FullHandshakeSslContext.create("TLS", svid(ALICE), CompositeSpiffeTrustManager
                .builder(this.bundles, SpiffeIdMatcher.of(BOB)).otherClients(() -> legacyClients).build());
        SSLContext site = context(key(this.legacy.issueForHost("localhost")),
                new SpiffeTrustManager(this.trust.bundles(), SpiffeIdMatcher.any()));
        SSLContext misnamedSite = context(key(this.legacy.issueForHost("elsewhere.example")),
                new SpiffeTrustManager(this.trust.bundles(), SpiffeIdMatcher.any()));

        try (SSLServerSocket spiffe = listen(spiffeServer); SSLServerSocket other = listen(site);
                SSLServerSocket misnamed = listen(misnamedSite)) {
            for (int i = 0; i < 3; i++) {
                exchange(client, spiffe, true);
            }
            assertThat(this.spiffeValidations).as("three connections, validated on both sides each time").hasValue(6);

            exchange(client, other, true);
            assertThatThrownBy(() -> exchange(client, misnamed, true)).isInstanceOf(IOException.class);
            assertThatThrownBy(() -> exchange(client, other, false)).as("no host name verification")
                    .isInstanceOf(IOException.class);

            // A client of the legacy authority, accepted by the server's other trust.
            SSLContext legacyClient = context(key(this.legacy.issueForHost("batch-17")),
                    new SpiffeTrustManager(this.trust.bundles(), SpiffeIdMatcher.of(ALICE)));
            exchange(legacyClient, spiffe, true);
        }
    }

    @Test
    @DisplayName("the full-handshake context creates sockets in every way a socket factory offers")
    void socketFactory() throws Exception {
        SSLContext client = FullHandshakeSslContext.create("TLS", svid(BOB), client().build());
        SSLContext server = FullHandshakeSslContext.create("TLS", svid(ALICE),
                CompositeSpiffeTrustManager.builder(this.bundles, SpiffeIdMatcher.of(BOB)).build());
        SSLSocketFactory factory = client.getSocketFactory();
        InetAddress loopback = InetAddress.getLoopbackAddress();

        try (SSLServerSocket listener = listen(server)) {
            int port = listener.getLocalPort();
            List<ThrowingSupplier<Socket>> ways = List.of(
                    () -> {
                        Socket socket = factory.createSocket();
                        socket.connect(new InetSocketAddress(loopback, port));
                        return socket;
                    },
                    () -> factory.createSocket("localhost", port),
                    () -> factory.createSocket("localhost", port, loopback, 0),
                    () -> factory.createSocket(loopback, port),
                    () -> factory.createSocket(loopback, port, loopback, 0),
                    () -> factory.createSocket(new Socket(loopback, port), "localhost", port, true));
            for (ThrowingSupplier<Socket> way : ways) {
                exchange((SSLSocket) way.get(), listener, true);
            }
        }
        assertThat(this.spiffeValidations).as("six connections, none resumed").hasValue(12);
        assertThat(factory.getDefaultCipherSuites()).isNotEmpty();
        assertThat(factory.getSupportedCipherSuites()).isNotEmpty();
    }

    @Test
    @DisplayName("the full-handshake context answers like an ordinary context, and is already initialised")
    void fullHandshakeContext() throws Exception {
        SSLContext context = FullHandshakeSslContext.create("TLS", svid(BOB), client().build());

        assertThat(context.getProtocol()).isEqualTo("TLS");
        assertThat(context.getDefaultSSLParameters().getProtocols()).isNotEmpty();
        assertThat(context.getSupportedSSLParameters().getProtocols()).contains("TLSv1.3");
        assertThat(context.getClientSessionContext()).isNotNull();
        assertThat(context.getServerSessionContext()).isNotNull();
        assertThat(context.createSSLEngine()).isNotNull();
        // Its managers are its own: initialising it again changes nothing.
        context.init(null, null, null);
        assertThatCode(() -> connect(context, server(svid(ALICE)), "alice.example", true)).doesNotThrowAnyException();
        assertThatThrownBy(() -> FullHandshakeSslContext.create("NoSuchProtocol", svid(BOB), client().build()))
                .isInstanceOf(IllegalStateException.class);
    }

    // --- resumed sessions ---

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "TLSv1.3", "TLSv1.2" })
    @DisplayName("control: an ordinary context resumes sessions, and a resumed session skips the trust manager")
    void ordinaryContextResumes(String protocol) throws Exception {
        SSLContext client = context(svid(BOB), new SpiffeTrustManager(this.bundles, SpiffeIdMatcher.of(ALICE)));
        SSLContext server = context(svid(ALICE), new SpiffeTrustManager(this.bundles, SpiffeIdMatcher.of(BOB)));

        for (int i = 0; i < 3; i++) {
            connect(client, server, "alice.example", true, protocol);
        }

        assertThat(this.spiffeValidations).as("one validation on each side, on the first handshake only").hasValue(2);
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "TLSv1.3", "TLSv1.2" })
    @DisplayName("a full-handshake context never resumes: both sides validate the peer on every connection")
    void fullHandshakeContextNeverResumes(String protocol) throws Exception {
        SSLContext client = FullHandshakeSslContext.create("TLS", svid(BOB), client().build());
        SSLContext server = FullHandshakeSslContext.create("TLS", svid(ALICE),
                CompositeSpiffeTrustManager.builder(this.bundles, SpiffeIdMatcher.of(BOB)).build());

        for (int i = 0; i < 3; i++) {
            connect(client, server, "alice.example", true, protocol);
        }

        assertThat(this.spiffeValidations).as("two validations per connection").hasValue(6);
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "TLSv1.3", "TLSv1.2" })
    @DisplayName("on an ordinary server context, the composite trust manager still stops sessions from being resumed")
    void compositeServerStopsResumptionOnAnOrdinaryContext(String protocol) throws Exception {
        AtomicInteger clientSide = new AtomicInteger();
        BundleSource<X509Bundle> counted = trustDomain -> {
            clientSide.incrementAndGet();
            return this.trust.bundles().getBundleForTrustDomain(trustDomain);
        };
        SSLContext client = context(svid(BOB), new SpiffeTrustManager(counted, SpiffeIdMatcher.of(ALICE)));
        SSLContext server = context(svid(ALICE),
                CompositeSpiffeTrustManager.builder(this.bundles, SpiffeIdMatcher.of(BOB)).build());

        for (int i = 0; i < 3; i++) {
            connect(client, server, "alice.example", true, protocol);
        }

        assertThat(this.spiffeValidations).as("the server validated every client").hasValue(3);
        assertThat(clientSide).as("so the client did full handshakes too").hasValue(3);
    }

    // --- harness ---

    @FunctionalInterface
    private interface ThrowingSupplier<T> {

        T get() throws Exception;
    }

    private static SSLServerSocket listen(SSLContext context) throws IOException {
        SSLServerSocket listener = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 10,
                InetAddress.getLoopbackAddress());
        listener.setNeedClientAuth(true);
        return listener;
    }

    private static void exchange(SSLContext client, SSLServerSocket listener, boolean verifyHostName) throws Exception {
        exchange((SSLSocket) client.getSocketFactory().createSocket("localhost", listener.getLocalPort()), listener,
                verifyHostName);
    }

    /** One byte each way over a new connection to the listener; the handshake happens on the first write. */
    private static void exchange(SSLSocket socket, SSLServerSocket listener, boolean verifyHostName) throws Exception {
        CompletableFuture<Void> serverSide = CompletableFuture.runAsync(() -> {
            try (Socket accepted = listener.accept()) {
                accepted.setSoTimeout(5000);
                int read = accepted.getInputStream().read();
                accepted.getOutputStream().write(read);
                accepted.getOutputStream().flush();
            } catch (IOException ex) {
                // The client's assertion reports a failed exchange.
            }
        });
        try (socket) {
            socket.setSoTimeout(5000);
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm(verifyHostName ? "HTTPS" : null);
            socket.setSSLParameters(parameters);
            socket.getOutputStream().write(7);
            socket.getOutputStream().flush();
            if (socket.getInputStream().read() != 7) {
                throw new IOException("the server did not answer");
            }
        } finally {
            serverSide.get(10, TimeUnit.SECONDS);
        }
    }

    private SSLContext server(KeyManager key) throws Exception {
        // A server that asks for no particular client; the tests of the client side do not look at it.
        // Its validations are not counted.
        return context(key, new SpiffeTrustManager(this.trust.bundles(), SpiffeIdMatcher.any()));
    }

    private KeyManager svid(String spiffeId) {
        X509Snapshot snapshot = this.pki.snapshot(spiffeId);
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

    private static X509ExtendedTrustManager trusting(TestPki authority) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("ca", authority.ca());
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(store);
        return (X509ExtendedTrustManager) factory.getTrustManagers()[0];
    }

    private static SSLContext context(KeyManager key, TrustManager trust) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[] { key }, new TrustManager[] { trust }, null);
        return context;
    }

    private static void connect(SSLContext client, SSLContext server, String host, boolean verifyHostName)
            throws SSLException {
        connect(client, server, host, verifyHostName, "TLSv1.3");
    }

    /** A mutual TLS handshake between a client engine that dials {@code host} and a server engine. */
    private static void connect(SSLContext clientContext, SSLContext serverContext, String host, boolean verifyHostName,
            String protocol) throws SSLException {
        SSLEngine client = clientContext.createSSLEngine(host, 443);
        client.setUseClientMode(true);
        SSLParameters parameters = client.getSSLParameters();
        parameters.setProtocols(new String[] { protocol });
        parameters.setEndpointIdentificationAlgorithm(verifyHostName ? "HTTPS" : null);
        client.setSSLParameters(parameters);
        SSLEngine server = serverContext.createSSLEngine();
        server.setUseClientMode(false);
        server.setNeedClientAuth(true);
        server.setEnabledProtocols(new String[] { protocol });

        ByteBuffer toServer = ByteBuffer.allocate(client.getSession().getPacketBufferSize() * 4);
        ByteBuffer toClient = ByteBuffer.allocate(server.getSession().getPacketBufferSize() * 4);
        client.beginHandshake();
        server.beginHandshake();
        int rounds = 0;
        while (handshaking(client) || handshaking(server) || toServer.position() > 0 || toClient.position() > 0) {
            if (++rounds > 200) {
                throw new SSLException("the handshake did not finish");
            }
            int before = toServer.position() + toClient.position();
            step(client, toServer, toClient);
            step(server, toClient, toServer);
            // After the handshake, deliver what is left, such as a TLS 1.3 session ticket, so a session can be cached.
            if (!handshaking(client) && !handshaking(server) && before == toServer.position() + toClient.position()) {
                drain(client, toClient);
                drain(server, toServer);
            }
        }
    }

    private static boolean handshaking(SSLEngine engine) {
        return engine.getHandshakeStatus() != HandshakeStatus.NOT_HANDSHAKING;
    }

    private static void step(SSLEngine engine, ByteBuffer out, ByteBuffer in) throws SSLException {
        switch (engine.getHandshakeStatus()) {
            case NEED_TASK -> {
                Runnable task;
                while ((task = engine.getDelegatedTask()) != null) {
                    task.run();
                }
            }
            case NEED_WRAP -> engine.wrap(ByteBuffer.allocate(0), out);
            case NEED_UNWRAP, NEED_UNWRAP_AGAIN -> drain(engine, in);
            default -> {
                // FINISHED or NOT_HANDSHAKING: this side has nothing to do in this round.
            }
        }
    }

    private static void drain(SSLEngine engine, ByteBuffer in) throws SSLException {
        in.flip();
        try {
            if (in.hasRemaining()) {
                engine.unwrap(in, ByteBuffer.allocate(engine.getSession().getApplicationBufferSize()));
            }
        } finally {
            in.compact();
        }
    }
}
