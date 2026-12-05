package io.spiffe.springboot.autoconfigure.ssl;

import org.springframework.boot.ssl.SslBundle;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509TrustManager;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/**
 * A Tomcat {@code SSLContext} built from a SPIFFE bundle's managers, so Tomcat's handshake applies the allow-list.
 *
 * @author bnasslahsen
 */
final class SpiffeTomcatSslContext implements org.apache.tomcat.util.net.SSLContext {

    private final javax.net.ssl.SSLContext context;

    private final X509KeyManager keyManager;

    private final X509TrustManager trustManager;

    SpiffeTomcatSslContext(SslBundle bundle) {
        this.context = bundle.createSslContext();
        this.keyManager = first(bundle.getManagers().getKeyManagers(), X509KeyManager.class);
        this.trustManager = first(bundle.getManagers().getTrustManagers(), X509TrustManager.class);
    }

    @Override
    public void init(KeyManager[] keyManagers, TrustManager[] trustManagers, SecureRandom random) {
        // Already initialised with the SPIFFE managers; managers Tomcat would pass are ignored on purpose.
    }

    @Override
    public void destroy() {
        // The bundle owns the context and its managers, which outlive Tomcat reloads.
    }

    @Override
    public SSLSessionContext getServerSessionContext() {
        return this.context.getServerSessionContext();
    }

    @Override
    public SSLEngine createSSLEngine() {
        return this.context.createSSLEngine();
    }

    @Override
    public SSLServerSocketFactory getServerSocketFactory() {
        return this.context.getServerSocketFactory();
    }

    @Override
    public SSLParameters getSupportedSSLParameters() {
        return this.context.getSupportedSSLParameters();
    }

    @Override
    public X509Certificate[] getCertificateChain(String alias) {
        return this.keyManager.getCertificateChain(alias);
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
        return this.trustManager.getAcceptedIssuers();
    }

    private static <T> T first(Object[] managers, Class<T> type) {
        return Arrays.stream(managers).filter(type::isInstance).map(type::cast).findFirst()
                .orElseThrow(() -> new IllegalStateException("the SPIFFE bundle has no " + type.getSimpleName()));
    }
}
