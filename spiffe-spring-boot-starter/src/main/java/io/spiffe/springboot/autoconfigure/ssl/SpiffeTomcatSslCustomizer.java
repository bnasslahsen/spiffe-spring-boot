package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.ssl.SpiffeSslBundle;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.http11.AbstractHttp11Protocol;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.tomcat.TomcatWebServerFactory;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.util.StringUtils;

/**
 * Hands Tomcat connectors serving a SPIFFE bundle an SSL context built from the bundle's managers rather than its stores.
 *
 * @author bnasslahsen
 */
final class SpiffeTomcatSslCustomizer implements WebServerFactoryCustomizer<TomcatWebServerFactory> {

    private final SslBundles bundles;

    SpiffeTomcatSslCustomizer(SslBundles bundles) {
        this.bundles = bundles;
    }

    @Override
    public void customize(TomcatWebServerFactory factory) {
        // Connector customizers run after Boot has applied the bundle's stores, so the context set here wins.
        factory.addConnectorCustomizers(connector -> customize(connector, factory.getSsl()));
    }

    private void customize(Connector connector, Ssl ssl) {
        if (!Ssl.isEnabled(ssl) || !(connector.getProtocolHandler() instanceof AbstractHttp11Protocol<?> protocol)) {
            return;
        }
        apply(protocol, protocol.getDefaultSSLHostConfigName(), ssl.getBundle());
        ssl.getServerNameBundles().forEach(named -> apply(protocol, named.serverName(), named.bundle()));
    }

    private void apply(AbstractHttp11Protocol<?> protocol, String hostName, String bundleName) {
        if (!StringUtils.hasText(bundleName)) {
            return;
        }
        SslBundle bundle = this.bundles.getBundle(bundleName);
        if (!(bundle instanceof SpiffeSslBundle)) {
            return;
        }
        // The managers read the live snapshot, so this one context stays current across rotations and bundle reloads.
        SpiffeTomcatSslContext context = new SpiffeTomcatSslContext(bundle);
        set(protocol, hostName, context);
        // Spring Boot reconfigures the host from the bundle's stores each time the bundle is updated, which is at every
        // SVID rotation. Up to 4.0.8 and 4.1.1 it did so with a new SSLHostConfig, which drops the context set above:
        // from the first rotation on, Tomcat would accept any SVID of a trusted trust domain and stop checking resumed
        // sessions. Boot registered its handler before this customizer ran, so this one runs after it and puts the
        // context back.
        this.bundles.addBundleUpdateHandler(bundleName, updated -> {
            if (set(protocol, hostName, context)) {
                protocol.reloadSslHostConfig(hostName);
            }
        });
    }

    /** Returns whether a certificate of the host did not already use {@code context}. */
    private static boolean set(AbstractHttp11Protocol<?> protocol, String hostName, SpiffeTomcatSslContext context) {
        boolean changed = false;
        for (SSLHostConfig config : protocol.findSslHostConfigs()) {
            if (hostName.equalsIgnoreCase(config.getHostName())) {
                for (SSLHostConfigCertificate certificate : config.getCertificates()) {
                    if (certificate.getSslContext() != context) {
                        certificate.setSslContext(context);
                        changed = true;
                    }
                }
            }
        }
        return changed;
    }
}
