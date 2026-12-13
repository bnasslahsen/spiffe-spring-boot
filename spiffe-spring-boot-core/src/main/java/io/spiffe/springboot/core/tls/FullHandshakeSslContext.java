package io.spiffe.springboot.core.tls;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

/**
 * An {@link SSLContext} whose connections never resume a TLS session, so every connection is a full handshake and
 * every peer goes through the trust manager.
 * <p>
 * JSSE does not consult the trust manager when a session is resumed. java-spiffe's {@code SpiffeSslContextFactory}
 * closes that gap by validating the peer again, but only for its own trust manager. For any other, such as
 * {@link CompositeSpiffeTrustManager}, this context closes it by giving every engine and every socket a session cache
 * of its own: there is never a session to resume, as a client or as a server. Connections are a little more
 * expensive to open; an established connection is unaffected.
 * <p>
 * A server socket factory keeps one session cache for the sockets it accepts; there, resumption is prevented by the
 * trust manager when it is a {@link CompositeSpiffeTrustManager}.
 *
 * @author bnasslahsen
 */
public final class FullHandshakeSslContext extends SSLContext {

    private FullHandshakeSslContext(Spi spi) {
        super(spi, spi.template.getProvider(), spi.template.getProtocol());
    }

    /**
     * Creates a context.
     *
     * @param protocol     the protocol of the context, such as {@code TLS}
     * @param keyManager   the key manager of every connection
     * @param trustManager the trust manager of every connection
     * @return the context, already initialised
     * @throws IllegalStateException if the JVM cannot create a context for the protocol
     */
    public static SSLContext create(String protocol, KeyManager keyManager, TrustManager trustManager) {
        return new FullHandshakeSslContext(new Spi(protocol, keyManager, trustManager));
    }

    private static final class Spi extends SSLContextSpi {

        private final String protocol;

        private final KeyManager[] keyManagers;

        private final TrustManager[] trustManagers;

        private final SecureRandom random = new SecureRandom();

        /** Answers what does not depend on a connection. No connection is made from it, so it holds no session. */
        private final SSLContext template;

        Spi(String protocol, KeyManager keyManager, TrustManager trustManager) {
            this.protocol = protocol;
            this.keyManagers = new KeyManager[] { keyManager };
            this.trustManagers = new TrustManager[] { trustManager };
            this.template = unshared();
        }

        /** A context that nothing else uses, so that what it caches is never found again. */
        private SSLContext unshared() {
            try {
                SSLContext context = SSLContext.getInstance(this.protocol);
                context.init(this.keyManagers, this.trustManagers, this.random);
                return context;
            } catch (GeneralSecurityException ex) {
                throw new IllegalStateException("could not create a " + this.protocol + " context", ex);
            }
        }

        @Override
        protected void engineInit(KeyManager[] keyManagers, TrustManager[] trustManagers, SecureRandom random) {
            // Already initialised with its own managers; others are ignored on purpose.
        }

        @Override
        protected SSLEngine engineCreateSSLEngine() {
            return unshared().createSSLEngine();
        }

        @Override
        protected SSLEngine engineCreateSSLEngine(String host, int port) {
            return unshared().createSSLEngine(host, port);
        }

        @Override
        protected SSLSocketFactory engineGetSocketFactory() {
            return new SocketFactory(this);
        }

        @Override
        protected SSLServerSocketFactory engineGetServerSocketFactory() {
            return unshared().getServerSocketFactory();
        }

        @Override
        protected SSLSessionContext engineGetServerSessionContext() {
            return this.template.getServerSessionContext();
        }

        @Override
        protected SSLSessionContext engineGetClientSessionContext() {
            return this.template.getClientSessionContext();
        }

        @Override
        protected SSLParameters engineGetDefaultSSLParameters() {
            return this.template.getDefaultSSLParameters();
        }

        @Override
        protected SSLParameters engineGetSupportedSSLParameters() {
            return this.template.getSupportedSSLParameters();
        }
    }

    /** Creates every socket from a context of its own. */
    private static final class SocketFactory extends SSLSocketFactory {

        private final Spi spi;

        SocketFactory(Spi spi) {
            this.spi = spi;
        }

        private SSLSocketFactory unshared() {
            return this.spi.unshared().getSocketFactory();
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return this.spi.template.getSocketFactory().getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return this.spi.template.getSocketFactory().getSupportedCipherSuites();
        }

        @Override
        public Socket createSocket() throws IOException {
            return unshared().createSocket();
        }

        @Override
        public Socket createSocket(Socket socket, String host, int port, boolean autoClose) throws IOException {
            return unshared().createSocket(socket, host, port, autoClose);
        }

        @Override
        public Socket createSocket(String host, int port) throws IOException {
            return unshared().createSocket(host, port);
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
            return unshared().createSocket(host, port, localHost, localPort);
        }

        @Override
        public Socket createSocket(InetAddress host, int port) throws IOException {
            return unshared().createSocket(host, port);
        }

        @Override
        public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
                throws IOException {
            return unshared().createSocket(address, port, localAddress, localPort);
        }
    }
}
