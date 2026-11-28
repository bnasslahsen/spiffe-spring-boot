package io.github.springbootspiffe.autoconfigure.jwt;

import io.github.springbootspiffe.autoconfigure.SpiffeProperties;
import io.github.springbootspiffe.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.github.springbootspiffe.core.SpiffeIdentitySource;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.restclient.RestClientCustomizer;
import org.springframework.boot.restclient.RestTemplateCustomizer;
import org.springframework.boot.webclient.WebClientCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;

/**
 * Contributes JWT-SVID bearer interceptors for RestClient/RestTemplate and WebClient, applied globally only when spiffe.jwt.client.auto-apply=true.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class,
		afterName = "io.github.springbootspiffe.swa.agentless.SwaAgentlessAutoConfiguration")
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeJwtClientAutoConfiguration {

	@Bean
	@ConditionalOnMissingBean
	public SpiffeJwtAudienceResolver spiffeJwtAudienceResolver(SpiffeProperties properties) {
		SpiffeProperties.Jwt.Client client = properties.getJwt().getClient();
		return new SpiffeJwtAudienceResolver(client.getDefaultAudience(), client.getAudiences());
	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnClass(ClientHttpRequestInterceptor.class)
	static class Blocking {

		@Bean
		@ConditionalOnMissingBean
		SpiffeJwtClientHttpRequestInterceptor spiffeJwtClientHttpRequestInterceptor(SpiffeIdentitySource source,
				SpiffeJwtAudienceResolver audiences) {
			return new SpiffeJwtClientHttpRequestInterceptor(source, audiences);
		}

		@Configuration(proxyBeanMethods = false)
		@ConditionalOnClass(RestClientCustomizer.class)
		@ConditionalOnBooleanProperty(name = "spiffe.jwt.client.auto-apply")
		static class AutoApply {

			@Bean
			RestClientCustomizer spiffeJwtRestClientCustomizer(SpiffeJwtClientHttpRequestInterceptor interceptor) {
				return builder -> builder.requestInterceptor(interceptor);
			}

			@Bean
			RestTemplateCustomizer spiffeJwtRestTemplateCustomizer(SpiffeJwtClientHttpRequestInterceptor interceptor) {
				return template -> template.getInterceptors().add(interceptor);
			}
		}
	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnClass(ExchangeFilterFunction.class)
	static class Reactive {

		@Bean
		@ConditionalOnMissingBean
		SpiffeJwtExchangeFilterFunction spiffeJwtExchangeFilterFunction(SpiffeIdentitySource source,
				SpiffeJwtAudienceResolver audiences) {
			return new SpiffeJwtExchangeFilterFunction(source, audiences);
		}

		@Configuration(proxyBeanMethods = false)
		@ConditionalOnClass(WebClientCustomizer.class)
		@ConditionalOnBooleanProperty(name = "spiffe.jwt.client.auto-apply")
		static class AutoApply {

			@Bean
			WebClientCustomizer spiffeJwtWebClientCustomizer(SpiffeJwtExchangeFilterFunction filter) {
				return builder -> builder.filter(filter);
			}
		}
	}
}
