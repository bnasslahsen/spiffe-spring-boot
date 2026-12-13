package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.ssl.SpiffeSslBundleRegistrar;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * Exposes the SVID as the "spiffe" SSL bundle, so server.ssl.bundle=spiffe or spring.http.clients.ssl.bundle=spiffe is
 * all an app needs.
 * <p>
 * Active when a {@link SpiffeIdentitySource} bean exists and neither {@code spiffe.enabled} nor
 * {@code spiffe.ssl.enabled} is {@code false}. Runs before Spring Boot's {@link SslAutoConfiguration}, so the bundles
 * are registered alongside any {@code spring.ssl.bundle.*} ones.
 * <p>
 * On an embedded Tomcat or Jetty, which Spring Boot configures from a bundle's key and trust stores only, and on an
 * embedded Reactor Netty server, it also hands each server serving a SPIFFE bundle that bundle's own SSL context, so the SPIFFE
 * trust manager and its allow-list apply to inbound handshakes, resumed TLS sessions included.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(before = SslAutoConfiguration.class, after = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@ConditionalOnBooleanProperty(name = "spiffe.ssl.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeSslAutoConfiguration {

    /**
     * Creates the {@link SpiffeSslBundleRegistrar} for the default bundle and every named bundle, unless the
     * application defines its own.
     * <p>
     * The default bundle is named {@code spiffe.ssl.bundle-name} and accepts the peers in
     * {@code spiffe.ssl.allowed-ids}; each entry of {@code spiffe.ssl.bundles} adds a bundle with its own allow-list.
     * An empty allow-list accepts the workload's own trust domain only, not the federated ones; {@code *} accepts any
     * SPIFFE ID whose chain verifies against a trusted bundle. A named bundle that reuses the default bundle's name
     * replaces the default bundle's allow-list.
     *
     * @param source     the identity source providing the X.509 SVID and bundles
     * @param properties the SPIFFE configuration properties
     * @return the SSL bundle registrar
     * @throws IllegalArgumentException if an allowed SPIFFE ID pattern does not start with {@code spiffe://}
     * @throws io.spiffe.exception.InvalidSpiffeIdException if an allowed SPIFFE ID pattern is otherwise not a valid
     *                                  SPIFFE ID or trust domain
     */
    @Bean
    @ConditionalOnMissingBean
    public SpiffeSslBundleRegistrar spiffeSslBundleRegistrar(SpiffeIdentitySource source, SpiffeProperties properties) {
        SpiffeProperties.Ssl ssl = properties.getSsl();
        List<String> ownTrustDomain = List.of(source.spiffeId().getTrustDomain().toIdString());
        Map<String, SpiffeIdMatcher> bundles = new LinkedHashMap<>();
        // The matchers read the properties on every handshake, so the lists follow them when they are bound again.
        bundles.put(ssl.getBundleName(), SpiffeIdMatcher.refreshing(orElse(ssl::getAllowedIds, ownTrustDomain)));
        ssl.getBundles().forEach((name, bundle) -> {
            List<String> registered = List.copyOf(bundle.getAllowedIds());
            bundles.put(name, SpiffeIdMatcher.refreshing(orElse(() -> {
                // A bundle that is no longer configured keeps the list it was registered with, rather than none.
                SpiffeProperties.Ssl.Bundle current = ssl.getBundles().get(name);
                return (current != null) ? current.getAllowedIds() : registered;
            }, ownTrustDomain)));
        });
        return new SpiffeSslBundleRegistrar(source, bundles);
    }

    // Empty means the own trust domain until a list is set; after that, empty reaches the matcher, which refuses it.
    private static Supplier<List<String>> orElse(Supplier<List<String>> allowedIds, List<String> ownTrustDomain) {
        AtomicBoolean set = new AtomicBoolean();
        return () -> {
            List<String> ids = allowedIds.get();
            if (ids != null && !ids.isEmpty()) {
                set.set(true);
                return ids;
            }
            return set.get() ? List.of() : ownTrustDomain;
        };
    }

    /** Boot configures Tomcat from a bundle's stores only; this makes Tomcat use the bundle's SSL context instead. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.boot.tomcat.TomcatWebServerFactory")
    static class TomcatSslConfiguration {

        @Bean
        SpiffeTomcatSslCustomizer spiffeTomcatSslCustomizer(SslBundles sslBundles) {
            return new SpiffeTomcatSslCustomizer(sslBundles);
        }
    }

    /** Boot builds the Netty context from a bundle's managers, which resumed sessions skip; this uses the bundle's context. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory")
    static class NettySslConfiguration {

        @Bean
        SpiffeNettySslCustomizer spiffeNettySslCustomizer(SslBundles sslBundles) {
            return new SpiffeNettySslCustomizer(sslBundles);
        }
    }

    /** Apache HttpClient 5 verifies hostnames itself, which no SVID can pass; see {@link SpiffeHttpComponentsTls}. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = { "org.springframework.boot.http.client.HttpComponentsClientHttpRequestFactoryBuilder",
            "org.springframework.boot.http.client.autoconfigure.ClientHttpRequestFactoryBuilderCustomizer",
            "org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy" })
    static class HttpComponentsClientConfiguration {

        @Bean
        SpiffeHttpComponentsTls.RequestFactoryCustomizer spiffeHttpComponentsRequestFactoryCustomizer() {
            return new SpiffeHttpComponentsTls.RequestFactoryCustomizer();
        }
    }

    /** The same for a {@code WebClient} on Apache HttpClient 5. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = { "org.springframework.boot.http.client.reactive.HttpComponentsClientHttpConnectorBuilder",
            "org.springframework.boot.http.client.autoconfigure.reactive.ClientHttpConnectorBuilderCustomizer",
            "org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy", "org.apache.hc.core5.reactive.ReactiveResponseConsumer",
            "reactor.core.publisher.Mono" })
    static class HttpComponentsConnectorConfiguration {

        @Bean
        SpiffeHttpComponentsTls.ConnectorCustomizer spiffeHttpComponentsConnectorCustomizer() {
            return new SpiffeHttpComponentsTls.ConnectorCustomizer();
        }
    }

    /** Boot configures Jetty from a bundle's stores only and never reloads them; this uses the bundle's context. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = { "org.springframework.boot.jetty.JettyWebServerFactory", "org.eclipse.jetty.server.Server" })
    static class JettySslConfiguration {

        @Bean
        SpiffeJettySslCustomizer spiffeJettySslCustomizer(SslBundles sslBundles) {
            return new SpiffeJettySslCustomizer(sslBundles);
        }
    }
}
