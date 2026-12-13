package io.spiffe.springboot.autoconfigure.observe;

import io.micrometer.core.instrument.binder.MeterBinder;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.observe.SpiffeSvidRotatedEvent;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Events and metrics for the SPIFFE identity.
 * <p>
 * Active when a {@link SpiffeIdentitySource} bean exists and {@code spiffe.enabled} is not {@code false}. It publishes
 * a {@link SpiffeSvidRotatedEvent} on each rotation and, when Micrometer is on the classpath, registers the SPIFFE
 * meters; Spring Boot's {@code management.metrics.enable.spiffe=false} turns them off.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
public class SpiffeObservabilityAutoConfiguration {

    @Bean
    SpiffeEventPublisher spiffeEventPublisher(SpiffeIdentitySource source, ApplicationEventPublisher publisher) {
        return new SpiffeEventPublisher(source, publisher);
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(MeterBinder.class)
    static class MetricsConfiguration {

        @Bean
        SpiffeMetrics spiffeMetrics(SpiffeIdentitySource source) {
            return new SpiffeMetrics(source);
        }
    }
}
