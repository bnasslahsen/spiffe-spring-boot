package io.spiffe.springboot.autoconfigure.ssl;

import io.netty.handler.ssl.JdkSslContext;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.ssl.SpiffeSslBundle;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory;
import org.springframework.boot.reactor.netty.NettyServerCustomizer;
import org.springframework.boot.ssl.DefaultSslBundleRegistry;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslStoreBundle;
import org.springframework.boot.web.server.Http2;
import org.springframework.boot.web.server.Ssl;
import reactor.netty.http.server.HttpServer;
import reactor.netty.tcp.SslProvider;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffeNettySslCustomizer}: when it replaces Boot's SSL setup and how.
 *
 * @author bnasslahsen
 */
class SpiffeNettySslCustomizerTest {

    private final TestIdentitySource source = new TestIdentitySource(TestPki.forTrustDomain("example.org"),
            "spiffe://example.org/app");

    private final DefaultSslBundleRegistry registry = new DefaultSslBundleRegistry();

    SpiffeNettySslCustomizerTest() {
        this.registry.registerBundle("spiffe",
                new SpiffeSslBundle(this.source, SpiffeIdMatcher.any(), this.source.snapshot()));
        this.registry.registerBundle("orders",
                new SpiffeSslBundle(this.source, SpiffeIdMatcher.any(), this.source.snapshot()));
        this.registry.registerBundle("plain", SslBundle.of(SslStoreBundle.NONE));
    }

    @Test
    @DisplayName("leaves the server alone when SSL is off or the bundle is not a SPIFFE bundle")
    void ignoresOtherSetups() {
        HttpServer server = HttpServer.create();
        assertThat(apply(null, null, server)).isSameAs(server);
        Ssl disabled = ssl("spiffe");
        disabled.setEnabled(false);
        assertThat(apply(disabled, null, server)).isSameAs(server);
        assertThat(apply(ssl(" "), null, server)).isSameAs(server);
        assertThat(apply(ssl("plain"), null, server)).isSameAs(server);
    }

    @Test
    @DisplayName("serves the SPIFFE bundle's context, without ALPN unless HTTP/2 is enabled")
    void installsContext() {
        assertThat(context(apply(ssl("spiffe"), null, HttpServer.create())).applicationProtocolNegotiator()
                .protocols()).isEmpty();
        Http2 http2 = new Http2();
        http2.setEnabled(true);
        assertThat(context(apply(ssl("spiffe"), http2, HttpServer.create())).applicationProtocolNegotiator()
                .protocols()).containsExactly("h2", "http/1.1");
    }

    @Test
    @DisplayName("SPIFFE server-name bundles are served too; a non-SPIFFE one keeps Boot's setup")
    void serverNameBundles() {
        Ssl spiffeNames = ssl("spiffe");
        spiffeNames.setServerNameBundles(List.of(new Ssl.ServerNameSslBundle("orders.example.org", "orders")));
        assertThat(context(apply(spiffeNames, null, HttpServer.create()))).isNotNull();
        Ssl mixed = ssl("spiffe");
        mixed.setServerNameBundles(List.of(new Ssl.ServerNameSslBundle("legacy.example.org", "plain")));
        HttpServer server = HttpServer.create();
        assertThat(apply(mixed, null, server)).isSameAs(server);
    }

    private HttpServer apply(Ssl ssl, Http2 http2, HttpServer server) {
        NettyReactiveWebServerFactory factory = new NettyReactiveWebServerFactory();
        factory.setSsl(ssl);
        factory.setHttp2(http2);
        new SpiffeNettySslCustomizer(this.registry).customize(factory);
        HttpServer result = server;
        for (NettyServerCustomizer customizer : factory.getServerCustomizers()) {
            result = customizer.apply(result);
        }
        return result;
    }

    private static JdkSslContext context(HttpServer server) {
        SslProvider provider = server.configuration().sslProvider();
        assertThat(provider).isNotNull();
        return (JdkSslContext) provider.getSslContext();
    }

    private static Ssl ssl(String bundle) {
        Ssl ssl = new Ssl();
        ssl.setBundle(bundle);
        ssl.setClientAuth(Ssl.ClientAuth.NEED);
        return ssl;
    }
}
