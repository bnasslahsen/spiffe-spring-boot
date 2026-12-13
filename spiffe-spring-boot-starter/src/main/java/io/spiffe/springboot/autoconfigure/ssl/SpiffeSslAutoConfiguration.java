package io.spiffe.springboot.autoconfigure.ssl;

import java.security.KeyStore;
import java.security.KeyStoreException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import javax.net.ssl.X509TrustManager;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.tls.CompositeSpiffeTrustManager;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.StringUtils;

/**
 * Exposes the SVID as the "spiffe" SSL bundle, so server.ssl.bundle=spiffe or spring.http.clients.ssl.bundle=spiffe is
 * all an app needs.
 * <p>
 * Active when a {@link SpiffeIdentitySource} bean exists and neither {@code spiffe.enabled} nor
 * {@code spiffe.ssl.enabled} is {@code false}. Runs before Spring Boot's {@link SslAutoConfiguration}, so the bundles
 * are registered alongside any {@code spring.ssl.bundle.*} ones.
 * <p>
 * On an embedded Tomcat, which Spring Boot configures from a bundle's key and trust stores only, and on an embedded
 * Reactor Netty server, it also hands each server serving a SPIFFE bundle that bundle's own SSL context, so the SPIFFE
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
     * An empty allow-list accepts any SPIFFE ID whose chain verifies against a trusted bundle. A named bundle that
     * reuses the default bundle's name replaces the default bundle's settings.
     * <p>
     * A bundle with {@code fallback-trust}, {@code hosts} or {@code additional-trust-bundle} gets a
     * {@link CompositeSpiffeTrustManager} and does not resume TLS sessions.
     *
     * @param source     the identity source providing the X.509 SVID and bundles
     * @param properties the SPIFFE configuration properties
     * @param sslBundles the application's SSL bundles, for {@code additional-trust-bundle}
     * @return the SSL bundle registrar
     * @throws IllegalArgumentException if an allowed SPIFFE ID pattern does not start with {@code spiffe://}, a host
     *                                  rule has no pattern, or {@code additional-trust-bundle} names a SPIFFE bundle
     * @throws io.spiffe.exception.InvalidSpiffeIdException if an allowed SPIFFE ID pattern is otherwise not a valid
     *                                  SPIFFE ID or trust domain
     */
    @Bean
    @ConditionalOnMissingBean
    public SpiffeSslBundleRegistrar spiffeSslBundleRegistrar(SpiffeIdentitySource source, SpiffeProperties properties,
            ObjectProvider<SslBundles> sslBundles) {
        Map<String, SpiffeIdMatcher> bundles = new LinkedHashMap<>();
        Map<String, CompositeSpiffeTrustManager> compositeTrust = new LinkedHashMap<>();
        settings(properties.getSsl()).forEach((name, bundle) -> {
            SpiffeIdMatcher allowed = SpiffeIdMatcher.of(bundle.getAllowedIds());
            bundles.put(name, allowed);
            CompositeSpiffeTrustManager composite = compositeTrust(name, source, allowed, bundle,
                    properties.getSsl(), sslBundles);
            if (composite != null) {
                compositeTrust.put(name, composite);
            }
        });
        return new SpiffeSslBundleRegistrar(source, bundles, compositeTrust);
    }

    /**
     * Fails startup when an {@code additional-trust-bundle} names an SSL bundle that does not exist or has no trust
     * material, rather than at the first handshake that needs it.
     *
     * @param properties the SPIFFE configuration properties
     * @param sslBundles the application's SSL bundles
     * @return the check, run once all singletons exist
     */
    @Bean
    SmartInitializingSingleton spiffeAdditionalTrustBundleCheck(SpiffeProperties properties,
            ObjectProvider<SslBundles> sslBundles) {
        return () -> settings(properties.getSsl()).values().stream()
                .map(SpiffeProperties.Bundle::getAdditionalTrustBundle).filter(StringUtils::hasText).distinct()
                .forEach(name -> new SslBundleTrust(sslBundles, name).get());
    }

    /** The settings of every SPIFFE bundle by name: the default one, then the named ones, which win on a same name. */
    private static Map<String, SpiffeProperties.Bundle> settings(SpiffeProperties.Ssl ssl) {
        Map<String, SpiffeProperties.Bundle> settings = new LinkedHashMap<>();
        settings.put(ssl.getBundleName(), ssl);
        settings.putAll(ssl.getBundles());
        return settings;
    }

    private static CompositeSpiffeTrustManager compositeTrust(String name, SpiffeIdentitySource source,
            SpiffeIdMatcher allowed, SpiffeProperties.Bundle bundle, SpiffeProperties.Ssl ssl,
            ObjectProvider<SslBundles> sslBundles) {
        boolean fallback = bundle.getFallbackTrust() == SpiffeProperties.FallbackTrust.SYSTEM;
        String additional = bundle.getAdditionalTrustBundle();
        if (!fallback && bundle.getHosts().isEmpty() && !StringUtils.hasText(additional)) {
            return null;
        }
        CompositeSpiffeTrustManager.Builder builder = CompositeSpiffeTrustManager.builder(source, allowed);
        bundle.getHosts().forEach((host, ids) -> {
            if (ids == null || ids.isEmpty()) {
                // An empty list would read as "any SPIFFE ID", which a rule for one host should never mean silently.
                throw new IllegalArgumentException("SSL bundle '" + name + "': hosts." + host
                        + " needs at least one SPIFFE ID pattern");
            }
            builder.host(host, SpiffeIdMatcher.of(ids));
        });
        if (fallback) {
            builder.otherServers(CompositeSpiffeTrustManager.systemTrust());
        }
        if (StringUtils.hasText(additional)) {
            if (additional.equals(ssl.getBundleName()) || ssl.getBundles().containsKey(additional)) {
                throw new IllegalArgumentException("SSL bundle '" + name + "': additional-trust-bundle '" + additional
                        + "' is a SPIFFE bundle; name the Spring Boot SSL bundle that holds the other authority");
            }
            builder.otherClients(new SslBundleTrust(sslBundles, additional));
        }
        return builder.build();
    }

    /**
     * The trust manager of a Spring Boot SSL bundle, looked up when a handshake needs it: the bundle is registered
     * after this configuration's own, and may be reloaded.
     */
    private static final class SslBundleTrust implements Supplier<X509TrustManager> {

        private final ObjectProvider<SslBundles> bundles;

        private final String name;

        private final AtomicReference<Map.Entry<SslBundle, X509TrustManager>> current = new AtomicReference<>();

        SslBundleTrust(ObjectProvider<SslBundles> bundles, String name) {
            this.bundles = bundles;
            this.name = name;
        }

        private static boolean hasCertificates(KeyStore trustStore) {
            try {
                return trustStore != null && trustStore.size() > 0;
            } catch (KeyStoreException ex) {
                return false;
            }
        }

        @Override
        public X509TrustManager get() {
            SslBundle bundle = this.bundles.getObject().getBundle(this.name);
            Map.Entry<SslBundle, X509TrustManager> cached = this.current.get();
            if (cached != null && cached.getKey() == bundle) {
                return cached.getValue();
            }
            // Without a trust store of its own, a bundle's trust managers are the JVM's default ones: every public
            // certificate authority would then be accepted for client certificates. Refuse that.
            if (!hasCertificates(bundle.getStores().getTrustStore())) {
                throw new IllegalStateException("SSL bundle '" + this.name + "', named by spiffe.ssl "
                        + "additional-trust-bundle, has no trust material: give it a trust store that holds the "
                        + "certificate authority of the callers without a SPIFFE ID");
            }
            X509TrustManager trustManager = Arrays.stream(bundle.getManagers().getTrustManagers())
                    .filter(X509TrustManager.class::isInstance).map(X509TrustManager.class::cast).findFirst()
                    .orElseThrow(() -> new IllegalStateException("SSL bundle '" + this.name
                            + "', named by spiffe.ssl additional-trust-bundle, has no X.509 trust manager"));
            this.current.set(Map.entry(bundle, trustManager));
            return trustManager;
        }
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
}
