package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Exposes the SVID as the "spiffe" SSL bundle, so server.ssl.bundle=spiffe or spring.http.clients.ssl.bundle=spiffe is
 * all an app needs.
 * <p>
 * Active when a {@link SpiffeIdentitySource} bean exists and {@code spiffe.ssl.enabled} is not {@code false}. Runs
 * before Spring Boot's {@link SslAutoConfiguration}, so the bundles are registered alongside any
 * {@code spring.ssl.bundle.*} ones.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(before = SslAutoConfiguration.class, after = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBean(SpiffeIdentitySource.class)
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
     * reuses the default bundle's name replaces the default bundle's allow-list.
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
        Map<String, SpiffeIdMatcher> bundles = new LinkedHashMap<>();
        bundles.put(ssl.getBundleName(), SpiffeIdMatcher.of(ssl.getAllowedIds()));
        ssl.getBundles().forEach((name, bundle) -> bundles.put(name, SpiffeIdMatcher.of(bundle.getAllowedIds())));
        return new SpiffeSslBundleRegistrar(source, bundles);
    }
}
