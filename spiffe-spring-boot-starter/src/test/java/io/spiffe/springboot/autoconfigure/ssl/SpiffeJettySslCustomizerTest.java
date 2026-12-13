package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.ssl.SpiffeSslBundle;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.jetty.JettyServerCustomizer;
import org.springframework.boot.jetty.servlet.JettyServletWebServerFactory;
import org.springframework.boot.ssl.DefaultSslBundleRegistry;
import org.springframework.boot.web.server.Http2;
import org.springframework.boot.web.server.Ssl;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

/**
 * Tests for {@link SpiffeJettySslCustomizer}: the setups it refuses instead of silently breaking.
 *
 * @author bnasslahsen
 */
class SpiffeJettySslCustomizerTest {

    private final TestIdentitySource source = new TestIdentitySource(TestPki.forTrustDomain("example.org"),
            "spiffe://example.org/app");

    private final DefaultSslBundleRegistry registry = new DefaultSslBundleRegistry();

    SpiffeJettySslCustomizerTest() {
        this.registry.registerBundle("spiffe",
                new SpiffeSslBundle(this.source, SpiffeIdMatcher.any(), this.source.snapshot()));
    }

    @Test
    @DisplayName("HTTP/2 on a SPIFFE bundle fails startup with a clear message, since every handshake would fail")
    void refusesHttp2() {
        Http2 http2 = new Http2();
        http2.setEnabled(true);
        assertThatIllegalStateException().isThrownBy(() -> apply(ssl(), http2))
                .withMessageContaining("server.http2.enabled");
    }

    @Test
    @DisplayName("server-name bundles fail startup, since the SPIFFE context would silently replace theirs")
    void refusesServerNameBundles() {
        Ssl ssl = ssl();
        ssl.setServerNameBundles(List.of(new Ssl.ServerNameSslBundle("api.example.org", "spiffe")));
        assertThatIllegalStateException().isThrownBy(() -> apply(ssl, null))
                .withMessageContaining("server-name-bundles");
    }

    @Test
    @DisplayName("HTTP/1.1 on a SPIFFE bundle is accepted")
    void acceptsHttp11() {
        assertThatCode(() -> apply(ssl(), null)).doesNotThrowAnyException();
    }

    private void apply(Ssl ssl, Http2 http2) {
        JettyServletWebServerFactory factory = new JettyServletWebServerFactory();
        factory.setSsl(ssl);
        factory.setHttp2(http2);
        new SpiffeJettySslCustomizer(this.registry).customize(factory);
        for (JettyServerCustomizer customizer : factory.getServerCustomizers()) {
            customizer.customize(new Server());
        }
    }

    private static Ssl ssl() {
        Ssl ssl = new Ssl();
        ssl.setBundle("spiffe");
        return ssl;
    }
}
