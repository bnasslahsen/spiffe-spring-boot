package org.springboot.spiffe.autoconfigure;

import org.springboot.spiffe.core.SpiffeIdentitySource;
import org.springboot.spiffe.core.workloadapi.WorkloadApiAddress;
import org.springboot.spiffe.core.workloadapi.WorkloadApiIdentitySource;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.env.Environment;

/**
 * Connects to a SPIRE or swa-agent Workload API when one is reachable; otherwise contributes nothing.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(afterName = "org.springboot.spiffe.swa.agentless.SwaAgentlessAutoConfiguration")
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeWorkloadApiAutoConfiguration {

	@Bean(destroyMethod = "close")
	@ConditionalOnMissingBean(SpiffeIdentitySource.class)
	@Conditional(OnWorkloadApiSocketCondition.class)
	public WorkloadApiIdentitySource spiffeIdentitySource(SpiffeProperties properties, Environment environment) {
		WorkloadApiAddress address = WorkloadApiAddresses.resolve(environment)
				.orElseThrow(() -> new IllegalStateException("SPIFFE Workload API socket disappeared during startup"));
		SpiffeProperties.WorkloadApi api = properties.getWorkloadApi();
		return WorkloadApiIdentitySource.connect(address, new WorkloadApiIdentitySource.Options(api.getInitTimeout(),
				properties.getJwt().getClient().getRefreshMargin(), java.time.Duration.ofSeconds(10), api.getSvidHint(),
				api.getMaxBackoff()));
	}
}
