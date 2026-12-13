package io.spiffe.springboot.autoconfigure.actuate;

import io.spiffe.springboot.actuate.SpiffeHealthIndicator;
import io.spiffe.springboot.actuate.SpiffeInfoContributor;
import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import org.springframework.boot.actuate.autoconfigure.info.ConditionalOnEnabledInfoContributor;
import org.springframework.boot.actuate.info.InfoContributor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.health.autoconfigure.contributor.ConditionalOnEnabledHealthIndicator;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Health indicator "spiffe" and the "spiffe" info contributor.
 * <p>
 * Active when a {@link SpiffeIdentitySource} bean exists and {@code spiffe.enabled} is not {@code false}. The {@link SpiffeHealthIndicator} is registered when Spring
 * Boot's health support is on the classpath and the {@code spiffe} health indicator is enabled
 * ({@code management.health.spiffe.enabled}, defaulting to {@code management.health.defaults.enabled}); it backs
 * off when a bean named {@code spiffeHealthIndicator} exists, and uses {@code spiffe.health.min-remaining} as its
 * threshold when set, otherwise {@code spiffe.health.min-remaining-ratio} of the SVID's lifetime. The {@link SpiffeInfoContributor} is registered when the actuator info support is on the classpath and
 * the {@code spiffe} info contributor is enabled ({@code management.info.spiffe.enabled}, defaulting to
 * {@code management.info.defaults.enabled}); it backs off when a bean named {@code spiffeInfoContributor} exists.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeActuatorAutoConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HealthIndicator.class)
    @ConditionalOnEnabledHealthIndicator("spiffe")
    static class HealthConfiguration {

        @Bean
        @ConditionalOnMissingBean(name = "spiffeHealthIndicator")
        SpiffeHealthIndicator spiffeHealthIndicator(SpiffeIdentitySource source, SpiffeProperties properties) {
            SpiffeProperties.Health health = properties.getHealth();
            return health.getMinRemaining() != null ? new SpiffeHealthIndicator(source, health.getMinRemaining())
                    : new SpiffeHealthIndicator(source, health.getMinRemainingRatio());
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
