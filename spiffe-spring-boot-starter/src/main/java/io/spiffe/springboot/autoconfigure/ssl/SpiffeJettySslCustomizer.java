package io.spiffe.springboot.autoconfigure.ssl;

import org.eclipse.jetty.server.ConnectionFactory;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.SecureRequestCustomizer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.springframework.boot.jetty.JettyWebServerFactory;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.util.StringUtils;

import javax.net.ssl.SSLContext;

/**
 * Hands Jetty connectors serving a SPIFFE bundle the bundle's own SSL context rather than its stores.
 * <p>
 * Spring Boot configures Jetty from a bundle's key and trust stores, and does not reload them when the bundle changes.
 * A Jetty server on the {@code spiffe} bundle would therefore accept any SVID from a trusted trust domain, keep serving
 * its first certificate after a rotation, and never check a peer again on a resumed TLS session. The bundle's
 * {@link SpiffeSslBundle#createSslContext() context} reads the live SVID and bundles, applies the allow-list and
 * validates the peer on resumed sessions.
 * <p>
 * Server customizers run after Boot has created its TLS connector, so the context set here wins. Jetty's check of the
 * request's host name against the certificate is switched off for these connectors: an SVID carries no DNS name, so the
 * check would answer 400 to every request, and the peer is identified by its SPIFFE ID instead.
 *
 * @author bnasslahsen
 */
final class SpiffeJettySslCustomizer implements WebServerFactoryCustomizer<JettyWebServerFactory> {

    private final SslBundles bundles;

    SpiffeJettySslCustomizer(SslBundles bundles) {
        this.bundles = bundles;
    }

    @Override
    public void customize(JettyWebServerFactory factory) {
        factory.addServerCustomizers(server -> customize(server, factory.getSsl()));
    }

    private void customize(Server server, Ssl ssl) {
        if (!Ssl.isEnabled(ssl) || !StringUtils.hasText(ssl.getBundle())
                || !(this.bundles.getBundle(ssl.getBundle()) instanceof SpiffeSslBundle bundle)) {
            return;
        }
        // The managers read the live snapshot, so this one context stays current across rotations.
        SSLContext context = bundle.createSslContext();
        for (Connector connector : server.getConnectors()) {
            for (ConnectionFactory connectionFactory : connector.getConnectionFactories()) {
                if (connectionFactory instanceof SslConnectionFactory sslConnectionFactory) {
                    sslConnectionFactory.getSslContextFactory().setSslContext(context);
                }
                if (connectionFactory instanceof HttpConfiguration.ConnectionFactory httpConnectionFactory) {
                    acceptAnyHostName(httpConnectionFactory.getHttpConfiguration());
                }
            }
        }
    }

    // An SVID carries no DNS name, so Jetty's check of the request host against the certificate answers 400 to all.
    private static void acceptAnyHostName(HttpConfiguration configuration) {
        SecureRequestCustomizer secure = configuration.getCustomizer(SecureRequestCustomizer.class);
        if (secure != null) {
            secure.setSniHostCheck(false);
        }
    }
}
