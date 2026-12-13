package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.ssl.SpiffeSslBundle;
import org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy;
import org.apache.hc.client5.http.ssl.DefaultHostnameVerifier;
import org.apache.hc.client5.http.ssl.HostnameVerificationPolicy;
import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;
import org.apache.hc.core5.reactor.ssl.SSLBufferMode;
import org.springframework.boot.http.client.HttpComponentsClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.autoconfigure.ClientHttpRequestFactoryBuilderCustomizer;
import org.springframework.boot.http.client.autoconfigure.reactive.ClientHttpConnectorBuilderCustomizer;
import org.springframework.boot.http.client.reactive.HttpComponentsClientHttpConnectorBuilder;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslOptions;
import org.springframework.core.Ordered;

/**
 * Lets Apache HttpClient 5 call SPIFFE peers.
 * <p>
 * Spring Boot builds the client's TLS strategy with HttpClient's own hostname verifier, which runs after the handshake
 * whatever the SSL context says. An SVID carries no DNS name, so every call on a SPIFFE bundle failed with
 * "Certificate subject doesn't contain a common name and does not have alternative names". For a
 * {@link SpiffeSslBundle} the strategy built here drops that verifier: the bundle's trust manager has already checked
 * the peer's SPIFFE ID against the allow-list during the handshake. Any other bundle gets the strategy Boot would have
 * built, hostname verification included.
 * <p>
 * Both customizers run first, so an application's own customizer still has the last word.
 *
 * @author bnasslahsen
 */
final class SpiffeHttpComponentsTls {

    private SpiffeHttpComponentsTls() {
    }

    static DefaultClientTlsStrategy strategy(SslBundle bundle) {
        if (bundle == null) {
            // A client built without a bundle: null leaves HttpClient's own default in place, as Boot does.
            return null;
        }
        SslOptions options = bundle.getOptions();
        if (bundle instanceof SpiffeSslBundle) {
            // CLIENT with a no-op verifier: neither HttpClient nor the JDK compares the host with the certificate.
            return new DefaultClientTlsStrategy(bundle.createSslContext(), options.getEnabledProtocols(),
                    options.getCiphers(), SSLBufferMode.STATIC, HostnameVerificationPolicy.CLIENT,
                    NoopHostnameVerifier.INSTANCE);
        }
        // Mirrors Boot 4.2's own strategy (HttpComponentsSslBundleTlsStrategy, package-private); recheck on Boot upgrades.
        return new DefaultClientTlsStrategy(bundle.createSslContext(), options.getEnabledProtocols(),
                options.getCiphers(), SSLBufferMode.STATIC, new DefaultHostnameVerifier());
    }

    /** For {@code RestClient} and {@code RestTemplate} on Apache HttpClient 5. */
    static final class RequestFactoryCustomizer
            implements ClientHttpRequestFactoryBuilderCustomizer<HttpComponentsClientHttpRequestFactoryBuilder>, Ordered {

        @Override
        public HttpComponentsClientHttpRequestFactoryBuilder customize(HttpComponentsClientHttpRequestFactoryBuilder builder) {
            return builder.withTlsSocketStrategyFactory(SpiffeHttpComponentsTls::strategy);
        }

        @Override
        public int getOrder() {
            return Ordered.HIGHEST_PRECEDENCE;
        }
    }

    /** For {@code WebClient} on Apache HttpClient 5. */
    static final class ConnectorCustomizer
            implements ClientHttpConnectorBuilderCustomizer<HttpComponentsClientHttpConnectorBuilder>, Ordered {

        @Override
        public HttpComponentsClientHttpConnectorBuilder customize(HttpComponentsClientHttpConnectorBuilder builder) {
            return builder.withTlsSocketStrategyFactory(SpiffeHttpComponentsTls::strategy);
        }

        @Override
        public int getOrder() {
            return Ordered.HIGHEST_PRECEDENCE;
        }
    }
}
