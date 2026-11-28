package io.github.springbootspiffe.autoconfigure.web;

import java.util.List;

import io.github.springbootspiffe.autoconfigure.SpiffeProperties;
import io.github.springbootspiffe.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.github.springbootspiffe.core.SpiffeIdentitySource;
import io.github.springbootspiffe.core.tls.SpiffeIdMatcher;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.reactive.config.WebFluxConfigurer;
import org.springframework.web.reactive.result.method.annotation.ArgumentResolverConfigurer;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Puts the mTLS caller's SPIFFE ID on every request, enforces spiffe.mtls.server.allowed-ids, and resolves @SpiffePeer.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class,
		afterName = "io.github.springbootspiffe.swa.agentless.SwaAgentlessAutoConfiguration")
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeWebAutoConfiguration {

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
	@ConditionalOnClass({ jakarta.servlet.Filter.class, WebMvcConfigurer.class, FilterRegistrationBean.class })
	static class Servlet {

		@Bean
		@ConditionalOnMissingBean(name = "spiffePeerAuthorizationFilter")
		FilterRegistrationBean<SpiffePeerAuthorizationFilter> spiffePeerAuthorizationFilter(SpiffeProperties properties) {
			SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
			FilterRegistrationBean<SpiffePeerAuthorizationFilter> registration = new FilterRegistrationBean<>(
					new SpiffePeerAuthorizationFilter(SpiffeIdMatcher.of(server.getAllowedIds()), server.getExcludePaths()));
			// Ahead of Spring Security, so its filters can already see the peer ID.
			registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
			return registration;
		}

		@Bean
		WebMvcConfigurer spiffePeerWebMvcConfigurer() {
			return new WebMvcConfigurer() {
				@Override
				public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
					resolvers.add(new SpiffePeerArgumentResolver());
				}
			};
		}
	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
	@ConditionalOnClass(WebFluxConfigurer.class)
	static class Reactive {

		@Bean
		@ConditionalOnMissingBean
		SpiffePeerWebFilter spiffePeerWebFilter(SpiffeProperties properties) {
			SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
			return new SpiffePeerWebFilter(SpiffeIdMatcher.of(server.getAllowedIds()), server.getExcludePaths());
		}

		@Bean
		WebFluxConfigurer spiffePeerWebFluxConfigurer() {
			return new WebFluxConfigurer() {
				@Override
				public void configureArgumentResolvers(ArgumentResolverConfigurer configurer) {
					configurer.addCustomResolver(new SpiffePeerReactiveArgumentResolver());
				}
			};
		}
	}
}
