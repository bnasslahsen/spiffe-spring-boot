package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.env.Environment;

/**
 * Fails startup when a setting that restricts callers is configured but there is no SPIFFE identity to enforce it with.
 * <p>
 * Every SPIFFE integration switches off when no {@link SpiffeIdentitySource} exists, so an allow-list, a JWT audience or
 * an application-defined {@code SpiffeAuthorizationPolicy} in an application whose agent socket is missing would
 * silently restrict nobody. This configuration turns
 * that into a startup failure. It is active unless {@code spiffe.enabled=false} or
 * {@code spiffe.workload-api.required=false}.
 * <p>
 * This only happens on the known-socket fallback: when {@code spiffe.workload-api.socket} or
 * {@code SPIFFE_ENDPOINT_SOCKET} is set, the identity source is always created and startup fails without an SVID.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@ConditionalOnMissingBean(SpiffeIdentitySource.class)
@Conditional(OnRestrictionsWithoutIdentityCondition.class)
public class SpiffeIdentityRequiredAutoConfiguration {

    /** Marker for the check below; never created. */
    static final class MissingIdentity {

        private MissingIdentity() {
        }
    }

    // SpiffeIdentityRequiredFailureAnalyzer turns this into Boot's startup failure report.
    @Bean
    MissingIdentity spiffeMissingIdentity(Environment environment, ListableBeanFactory beanFactory) {
        throw new SpiffeIdentityRequiredException(
                OnRestrictionsWithoutIdentityCondition.restrictions(environment, beanFactory));
    }
}
