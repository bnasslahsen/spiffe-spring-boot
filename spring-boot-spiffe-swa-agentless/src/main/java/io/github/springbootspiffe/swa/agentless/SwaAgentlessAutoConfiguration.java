package io.github.springbootspiffe.swa.agentless;

import java.nio.file.Path;

import io.github.springbootspiffe.autoconfigure.SpiffeProperties;
import io.github.springbootspiffe.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.github.springbootspiffe.core.SpiffeIdentitySource;
import io.github.springbootspiffe.swa.agentless.exchange.ClientConfig;
import io.github.springbootspiffe.swa.agentless.exchange.GcpMetadataCredentialSource;
import io.github.springbootspiffe.swa.agentless.exchange.IdentityExchangeClient;
import io.github.springbootspiffe.swa.agentless.exchange.WorkloadCredentialSource;
import io.github.springbootspiffe.swa.agentless.exchange.trust.BundleParsers;
import io.github.springbootspiffe.swa.agentless.exchange.trust.FetchFromUrl;
import io.github.springbootspiffe.swa.agentless.exchange.trust.RootCaProvider;
import io.github.springbootspiffe.swa.agentless.exchange.trust.StaticBundle;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.util.StringUtils;

/**
 * Agentless IDIRA SWA identity: active once spiffe.swa.agentless.server-address is set, and then preferred over any Workload API socket.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(before = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@ConditionalOnProperty(prefix = "spiffe.swa.agentless", name = "server-address")
@EnableConfigurationProperties({ SwaAgentlessProperties.class, SpiffeProperties.class })
public class SwaAgentlessAutoConfiguration {

	@Bean
	@ConditionalOnMissingBean
	public RootCaProvider swaRootCaProvider(SwaAgentlessProperties properties) {
		requireTheBasics(properties);
		boolean hasUrl = StringUtils.hasText(properties.getCaBundleUrl());
		boolean hasPath = StringUtils.hasText(properties.getCaBundlePath());
		if (hasUrl && hasPath) {
			throw new IllegalStateException("set either spiffe.swa.agentless.ca-bundle-url or ca-bundle-path, not both");
		}
		if (hasUrl) {
			return new FetchFromUrl(properties.getCaBundleUrl(), properties.getTimeout(), BundleParsers.auto());
		}
		if (hasPath) {
			return new StaticBundle(Path.of(properties.getCaBundlePath()));
		}
		throw new IllegalStateException("set spiffe.swa.agentless.ca-bundle-url or ca-bundle-path: swa-server's"
				+ " certificate and every peer SVID are issued by trust domain \"" + properties.getTrustDomain()
				+ "\"'s own CA, which no public root signs");
	}

	@Bean
	@ConditionalOnMissingBean
	public ClientConfig swaClientConfig(SwaAgentlessProperties properties, RootCaProvider rootCaProvider) {
		requireTheBasics(properties);
		ClientConfig.Builder builder = ClientConfig.builder(properties.getServerAddress(), properties.getTrustDomain())
				.tls(properties.isTls())
				.extraRootCa(rootCaProvider)
				.timeout(properties.getTimeout());
		if (StringUtils.hasText(properties.getServerSpiffeId())) {
			builder.serverSpiffeId(properties.getServerSpiffeId());
		}
		return builder.build();
	}

	@Bean
	@ConditionalOnMissingBean
	public WorkloadCredentialSource swaWorkloadCredentialSource(SwaAgentlessProperties properties) {
		return new GcpMetadataCredentialSource(properties.getMetadataBaseUrl(), properties.getTimeout());
	}

	@Bean(destroyMethod = "close")
	@ConditionalOnMissingBean
	public IdentityExchangeClient swaIdentityExchangeClient(ClientConfig clientConfig) {
		return new IdentityExchangeClient(clientConfig);
	}

	@Bean(destroyMethod = "close")
	@ConditionalOnMissingBean(SpiffeIdentitySource.class)
	public SwaAgentlessIdentitySource spiffeIdentitySource(IdentityExchangeClient client,
			WorkloadCredentialSource credentials, RootCaProvider rootCaProvider, SwaAgentlessProperties properties,
			SpiffeProperties spiffe) {
		if (properties.getRenewRatio() <= 0 || properties.getRenewRatio() >= 1) {
			throw new IllegalStateException("spiffe.swa.agentless.renew-ratio must be between 0 and 1, exclusive");
		}
		return new SwaAgentlessIdentitySource(client, credentials, rootCaProvider,
				new SwaAgentlessIdentitySource.Settings(properties.getTrustDomain(), properties.getCredentialAudience(),
						properties.getRenewRatio(), properties.getTimeout(), properties.getJwtBundleUrl(),
						properties.getJwtBundleRefresh(), spiffe.getJwt().getClient().getRefreshMargin()));
	}

	private static void requireTheBasics(SwaAgentlessProperties properties) {
		if (!StringUtils.hasText(properties.getTrustDomain())) {
			throw new IllegalStateException("spiffe.swa.agentless.trust-domain is required when server-address is set");
		}
	}
}
