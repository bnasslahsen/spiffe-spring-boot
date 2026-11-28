package org.springboot.spiffe.autoconfigure.jwt;

import java.util.Set;

import org.springboot.spiffe.autoconfigure.SpiffeProperties;
import org.springboot.spiffe.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import org.springboot.spiffe.core.SpiffeIdentityException;
import org.springboot.spiffe.core.SpiffeIdentitySource;
import org.springboot.spiffe.core.jwt.SpiffeJwtValidator;
import org.springboot.spiffe.core.tls.SpiffeIdMatcher;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;

/**
 * Validates bearer JWT-SVIDs for Spring Security's resource server once spiffe.jwt.resource-server.audiences is set.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class,
		afterName = "org.springboot.spiffe.swa.agentless.SwaAgentlessAutoConfiguration",
		beforeName = { "org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration",
				"org.springframework.boot.security.oauth2.server.resource.autoconfigure.reactive.ReactiveOAuth2ResourceServerAutoConfiguration" })
@ConditionalOnClass(JwtDecoder.class)
@ConditionalOnBean(SpiffeIdentitySource.class)
@Conditional(OnJwtResourceServerCondition.class)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeResourceServerAutoConfiguration {

	@Bean
	@ConditionalOnMissingBean
	public SpiffeJwtValidator spiffeJwtValidator(SpiffeIdentitySource source, SpiffeProperties properties) {
		SpiffeProperties.Jwt.ResourceServer rs = properties.getJwt().getResourceServer();
		return new SpiffeJwtValidator(() -> source.jwtBundles().orElseThrow(() -> new SpiffeIdentityException(
				"the " + source.sourceType() + " identity source has no JWT bundles to validate JWT-SVIDs with")),
				Set.copyOf(rs.getAudiences()), SpiffeIdMatcher.of(rs.getAllowedIds()));
	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
	static class Servlet {

		@Bean
		@ConditionalOnMissingBean(JwtDecoder.class)
		SpiffeJwtDecoder spiffeJwtDecoder(SpiffeJwtValidator validator) {
			return new SpiffeJwtDecoder(validator);
		}
	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
	@ConditionalOnClass(Mono.class)
	static class Reactive {

		@Bean
		@ConditionalOnMissingBean(ReactiveJwtDecoder.class)
		ReactiveJwtDecoder spiffeReactiveJwtDecoder(SpiffeJwtValidator validator) {
			SpiffeJwtDecoder decoder = new SpiffeJwtDecoder(validator);
			return token -> Mono.fromCallable(() -> decoder.decode(token)).subscribeOn(Schedulers.boundedElastic());
		}
	}
}
