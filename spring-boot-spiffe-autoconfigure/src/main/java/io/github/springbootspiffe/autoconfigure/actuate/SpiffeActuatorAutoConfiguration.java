package io.github.springbootspiffe.autoconfigure.actuate;

import io.github.springbootspiffe.autoconfigure.SpiffeProperties;
import io.github.springbootspiffe.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.github.springbootspiffe.core.SpiffeIdentitySource;

import org.springframework.boot.actuate.autoconfigure.info.ConditionalOnEnabledInfoContributor;
import org.springframework.boot.actuate.info.InfoContributor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.health.autoconfigure.contributor.ConditionalOnEnabledHealthIndicator;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Health indicator "spiffe" and the "spiffe" info contributor.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class,
		afterName = "io.github.springbootspiffe.swa.agentless.SwaAgentlessAutoConfiguration")
@ConditionalOnBean(SpiffeIdentitySource.class)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeActuatorAutoConfiguration {

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnClass(HealthIndicator.class)
	@ConditionalOnEnabledHealthIndicator("spiffe")
	static class HealthConfiguration {

		@Bean
		@ConditionalOnMissingBean(name = "spiffeHealthIndicator")
		SpiffeHealthIndicator spiffeHealthIndicator(SpiffeIdentitySource source, SpiffeProperties properties) {
			return new SpiffeHealthIndicator(source, properties.getHealth().getMinRemaining());
		}
	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnClass({ InfoContributor.class, ConditionalOnEnabledInfoContributor.class })
	@ConditionalOnEnabledInfoContributor("spiffe")
	static class InfoConfiguration {

		@Bean
		@ConditionalOnMissingBean(name = "spiffeInfoContributor")
		SpiffeInfoContributor spiffeInfoContributor(SpiffeIdentitySource source) {
			return new SpiffeInfoContributor(source);
		}
	}
}
