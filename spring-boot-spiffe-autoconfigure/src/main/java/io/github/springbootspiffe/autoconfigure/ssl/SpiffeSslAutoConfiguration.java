package io.github.springbootspiffe.autoconfigure.ssl;

import java.util.LinkedHashMap;
import java.util.Map;

import io.github.springbootspiffe.autoconfigure.SpiffeProperties;
import io.github.springbootspiffe.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.github.springbootspiffe.core.SpiffeIdentitySource;
import io.github.springbootspiffe.core.tls.SpiffeIdMatcher;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

/**
 * Exposes the SVID as the "spiffe" SSL bundle, so server.ssl.bundle=spiffe or spring.http.clients.ssl.bundle=spiffe is all an app needs.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(before = SslAutoConfiguration.class, after = SpiffeWorkloadApiAutoConfiguration.class,
		afterName = "io.github.springbootspiffe.swa.agentless.SwaAgentlessAutoConfiguration")
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.ssl.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeSslAutoConfiguration {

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
