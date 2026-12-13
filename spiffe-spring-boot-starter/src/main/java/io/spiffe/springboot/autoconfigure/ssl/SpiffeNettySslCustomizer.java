package io.spiffe.springboot.autoconfigure.ssl;

import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.IdentityCipherSuiteFilter;
import io.netty.handler.ssl.JdkSslContext;
import io.netty.handler.ssl.SslContext;
import io.spiffe.springboot.ssl.SpiffeSslBundle;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.server.Http2;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import reactor.netty.http.server.HttpServer;
import reactor.netty.tcp.SslProvider;

import java.util.Map;
import java.util.TreeMap;

/**
 * Serves a {@link SpiffeSslBundle} on Reactor Netty through a Netty {@link JdkSslContext} around the bundle's
 * {@link SpiffeSslBundle#createSslContext() context}, so the peer is also validated when a TLS session is resumed.
 * <p>
 * Boot builds its Netty context from the bundle's managers, which resumed sessions skip. When a server-name bundle is
 * not a {@link SpiffeSslBundle}, Boot's configuration is kept as is, since Reactor Netty cannot extend its SNI
 * mappings.
 *
 * @author bnasslahsen
 */
final class SpiffeNettySslCustomizer implements WebServerFactoryCustomizer<NettyReactiveWebServerFactory> {

    private static final Log log = LogFactory.getLog(SpiffeNettySslCustomizer.class);

    private final SslBundles bundles;

    SpiffeNettySslCustomizer(SslBundles bundles) {
        this.bundles = bundles;
    }

    @Override
    public void customize(NettyReactiveWebServerFactory factory) {
        // Server customizers run after Boot has applied the bundle, so the context set here wins.
        factory.addServerCustomizers(server -> customize(server, factory.getSsl(), factory.getHttp2()));
    }

    private HttpServer customize(HttpServer server, Ssl ssl, Http2 http2) {
        String name = Ssl.isEnabled(ssl) ? ssl.getBundle() : null;
        if (name == null || name.isBlank() || !(this.bundles.getBundle(name) instanceof SpiffeSslBundle bundle)) {
            return server;
        }
        ClientAuth clientAuth = Ssl.ClientAuth.map(ssl.getClientAuth(), ClientAuth.NONE, ClientAuth.OPTIONAL,
                ClientAuth.REQUIRE);
        boolean h2 = http2 != null && http2.isEnabled();
        Map<String, SslProvider> serverNames = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (Ssl.ServerNameSslBundle named : ssl.getServerNameBundles()) {
            if (!(this.bundles.getBundle(named.bundle()) instanceof SpiffeSslBundle namedBundle)) {
                log.warn("server name " + named.serverName() + " uses a bundle that is not a SPIFFE bundle; "
                        + "resumed TLS sessions are not validated again on this Reactor Netty server");
                return server;
            }
            serverNames.put(named.serverName(), provider(namedBundle, clientAuth, h2));
        }
        SslProvider defaultProvider = provider(bundle, clientAuth, h2);
        return server.secure(spec -> spec.sslContext(defaultProvider.getSslContext()).setSniAsyncMappings(
                (serverName, promise) -> promise.setSuccess((serverName != null)
                        ? serverNames.getOrDefault(serverName, defaultProvider) : defaultProvider)));
    }

    private static SslProvider provider(SslBundle bundle, ClientAuth clientAuth, boolean h2) {
        ApplicationProtocolConfig alpn = h2 ? new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
                ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                ApplicationProtocolNames.HTTP_2, ApplicationProtocolNames.HTTP_1_1) : ApplicationProtocolConfig.DISABLED;
        SslContext context = new JdkSslContext(bundle.createSslContext(), false, null,
                IdentityCipherSuiteFilter.INSTANCE, alpn, clientAuth, null, false);
        return SslProvider.builder().sslContext(context).build();
    }
}
