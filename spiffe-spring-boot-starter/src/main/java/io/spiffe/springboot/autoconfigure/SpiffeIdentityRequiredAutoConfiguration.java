package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.env.Environment;

/**
 * Fails startup when a setting that restricts callers is configured but there is no SPIFFE identity to enforce it with.
 * <p>
 * Every SPIFFE integration switches off when no {@link SpiffeIdentitySource} exists, so an allow-list or a JWT audience
 * configured for an application whose agent socket is missing would silently restrict nobody. This configuration turns
 * that into a startup failure. It is active unless {@code spiffe.enabled=false} or
 * {@code spiffe.workload-api.required=false}.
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

    @Bean
    MissingIdentity spiffeMissingIdentity(Environment environment) {
        throw new SpiffeIdentityException(OnRestrictionsWithoutIdentityCondition.restrictions(environment)
                + " would not be enforced: there is no SPIFFE identity, because no Workload API socket is configured"
                + " (spiffe.workload-api.socket, SPIFFE_ENDPOINT_SOCKET) or found at a known path. Mount the agent"
                + " socket, or set spiffe.workload-api.required=false to start without SPIFFE, for example on a"
                + " developer machine");
    }
}
