package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.ssl.SpiffeSslBundle;
import org.eclipse.jetty.server.ConnectionFactory;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.SecureRequestCustomizer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.springframework.boot.jetty.JettyWebServerFactory;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.server.Http2;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;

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
 * <p>
 * Startup fails when {@code server.http2.enabled} is set, since Jetty's ALPN negotiation fails on java-spiffe's SSL
 * context and every handshake would be refused, and when server-name bundles are set, since the one context set here
 * would silently replace theirs.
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
        factory.addServerCustomizers(server -> customize(server, factory.getSsl(), factory.getHttp2()));
    }

    private void customize(Server server, Ssl ssl, Http2 http2) {
        String name = Ssl.isEnabled(ssl) ? ssl.getBundle() : null;
        if (name == null || name.isBlank() || !(this.bundles.getBundle(name) instanceof SpiffeSslBundle bundle)) {
            return;
        }
        if (http2 != null && http2.isEnabled()) {
            throw new IllegalStateException("server.http2.enabled is not supported on Jetty with the SPIFFE bundle \""
                    + name + "\": ALPN fails on java-spiffe's SSL context; disable HTTP/2, or use Tomcat or Reactor Netty");
        }
        if (!ssl.getServerNameBundles().isEmpty()) {
            throw new IllegalStateException("server.ssl.server-name-bundles is not supported on Jetty with the SPIFFE"
                    + " bundle \"" + name + "\"; use Tomcat or Reactor Netty");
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
