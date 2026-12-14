package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.provider.SpiffeProviderConstants;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.X509KeyManager;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests a client that takes the {@code spiffe} bundle once at startup, as the Kafka, RabbitMQ, MongoDB, Cassandra,
 * Elasticsearch and Redis integrations of Spring Boot do: it keeps presenting the current SVID after a rotation.
 *
 * @author bnasslahsen
 */
class SpiffeBundleTakenOnceTest {

    private final TestIdentitySource identity = new TestIdentitySource(TestPki.forTrustDomain("example.org"),
            "spiffe://example.org/app");

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeWorkloadApiAutoConfiguration.class,
                    SpiffeSslAutoConfiguration.class, SslAutoConfiguration.class))
            .withBean(SpiffeIdentitySource.class, () -> this.identity);

    @Test
    @DisplayName("an SSLContext or key manager taken before a rotation presents the rotated SVID")
    void takenBeforeRotation() {
        this.runner.run(context -> {
            SslBundle bundle = context.getBean(SslBundles.class).getBundle("spiffe");
            SSLContext takenOnce = bundle.createSslContext();
            X509KeyManager keyManager = (X509KeyManager) bundle.getManagers().getKeyManagers()[0];

            X509Snapshot rotated = this.identity.rotate();
            BigInteger serial = rotated.leaf().getSerialNumber();

            SSLContext server = context.getBean(SslBundles.class).getBundle("spiffe").createSslContext();
            assertThat(clientCertificateSerial(takenOnce, server)).isEqualTo(serial);
            assertThat(keyManager.getCertificateChain(SpiffeProviderConstants.DEFAULT_ALIAS)[0].getSerialNumber()).isEqualTo(serial);
        });
    }

    @Test
    @DisplayName("the key store snapshot does not follow a rotation, so a client that copies it keeps the first SVID")
    void storesAreASnapshot() {
        this.runner.run(context -> {
            SslBundle bundle = context.getBean(SslBundles.class).getBundle("spiffe");
            BigInteger first = this.identity.snapshot().leaf().getSerialNumber();
            this.identity.rotate();
            X509Certificate stored = (X509Certificate) bundle.getStores().getKeyStore()
                    .getCertificate(bundle.getStores().getKeyStore().aliases().nextElement());
            assertThat(stored.getSerialNumber()).isEqualTo(first);
        });
    }

    // Runs a TLS handshake in memory and returns the serial of the certificate the client presented.
    private static BigInteger clientCertificateSerial(SSLContext client, SSLContext server) throws Exception {
        SSLEngine clientEngine = client.createSSLEngine("app", 443);
        clientEngine.setUseClientMode(true);
        SSLEngine serverEngine = server.createSSLEngine();
        serverEngine.setUseClientMode(false);
        serverEngine.setNeedClientAuth(true);
        int size = Math.max(clientEngine.getSession().getPacketBufferSize(),
                serverEngine.getSession().getPacketBufferSize());
        ByteBuffer toServer = ByteBuffer.allocate(size);
        ByteBuffer toClient = ByteBuffer.allocate(size);
        ByteBuffer empty = ByteBuffer.allocate(0);
        ByteBuffer sink = ByteBuffer.allocate(size);
        clientEngine.beginHandshake();
        serverEngine.beginHandshake();
        for (int i = 0; i < 100 && !(done(clientEngine) && done(serverEngine)); i++) {
            step(clientEngine, empty, toServer, toClient, sink);
            step(serverEngine, empty, toClient, toServer, sink);
        }
        assertThat(done(clientEngine) && done(serverEngine)).as("handshake finished").isTrue();
        return ((X509Certificate) serverEngine.getSession().getPeerCertificates()[0]).getSerialNumber();
    }

    private static boolean done(SSLEngine engine) {
        HandshakeStatus status = engine.getHandshakeStatus();
        return status == HandshakeStatus.NOT_HANDSHAKING || status == HandshakeStatus.FINISHED;
    }

    private static void step(SSLEngine engine, ByteBuffer empty, ByteBuffer out, ByteBuffer in, ByteBuffer sink)
            throws SSLException {
        SSLEngineResult result = engine.wrap(empty, out);
        runTasks(engine, result);
        in.flip();
        while (in.hasRemaining()) {
            sink.clear();
            result = engine.unwrap(in, sink);
            runTasks(engine, result);
            if (result.bytesConsumed() == 0) {
                break;
            }
        }
        in.compact();
    }

    private static void runTasks(SSLEngine engine, SSLEngineResult result) {
        if (result.getHandshakeStatus() == HandshakeStatus.NEED_TASK) {
            Runnable task;
            while ((task = engine.getDelegatedTask()) != null) {
                task.run();
            }
        }
    }
}
