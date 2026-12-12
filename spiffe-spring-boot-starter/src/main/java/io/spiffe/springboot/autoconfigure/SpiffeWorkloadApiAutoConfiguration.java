package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import io.spiffe.springboot.core.workloadapi.WorkloadApiIdentitySource;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.env.Environment;

import java.time.Duration;

/**
 * Connects to a SPIFFE Workload API (such as a SPIRE agent's) when one is reachable; otherwise contributes nothing.
 * <p>
 * Active unless {@code spiffe.enabled=false}. An identity source defined by the application takes precedence, and
 * this configuration then backs off.
 *
 * @author bnasslahsen
 */
@AutoConfiguration
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeWorkloadApiAutoConfiguration {

    /**
     * Creates the {@link WorkloadApiIdentitySource} that watches the Workload API for X.509 SVIDs, X.509 bundles and
     * JWT bundles.
     * <p>
     * Created only when no other {@link SpiffeIdentitySource} bean exists and a Workload API address is configured
     * ({@code spiffe.workload-api.socket}), exported in {@code SPIFFE_ENDPOINT_SOCKET}, or found among
     * {@code spiffe.workload-api.known-sockets}. With {@code spiffe.workload-api.required=true} it is
     * always created, and waits for a socket to appear before failing. Construction blocks until the first X.509 SVID
     * arrives or {@code spiffe.workload-api.init-timeout} elapses, socket wait included, in which case application
     * startup fails rather than running without an identity. Up to {@code spiffe.jwt.client.cache-size} JWT-SVIDs are
     * cached and renewed {@code spiffe.jwt.client.refresh-margin} before expiry,
     * each fetch is bounded by a fixed 10-second deadline, and reconnects back off up to
     * {@code spiffe.workload-api.max-backoff}. The source is closed when the context shuts down.
     *
     * @param properties  the SPIFFE configuration properties
     * @param environment the environment the Workload API address is resolved from
     * @return the connected identity source
     * @throws IllegalArgumentException if the configured or exported Workload API address is malformed
     * @throws IllegalStateException    if the Workload API socket can no longer be resolved when the bean is created
     * @throws io.spiffe.springboot.core.exception.SpiffeIdentityException if a required Workload API socket does not
     *                                  appear, no X.509 SVID is received within the initial timeout, or the wait is
     *                                  interrupted
     */
    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean(SpiffeIdentitySource.class)
    @Conditional(OnWorkloadApiSocketCondition.class)
    public WorkloadApiIdentitySource spiffeIdentitySource(SpiffeProperties properties, Environment environment) {
        SpiffeProperties.WorkloadApi api = properties.getWorkloadApi();
        long start = System.nanoTime();
        WorkloadApiAddress address = Boolean.TRUE.equals(api.getRequired())
                ? WorkloadApiAddresses.await(environment, api.getInitTimeout(), api.getKnownSockets())
                : WorkloadApiAddresses.resolve(environment).orElseThrow(
                        () -> new IllegalStateException("SPIFFE Workload API socket disappeared during startup"));
        // One budget: the time spent waiting for the socket is taken from the wait for the first SVID.
        Duration remaining = api.getInitTimeout().minusNanos(System.nanoTime() - start);
        Duration initTimeout = remaining.isNegative() || remaining.isZero() ? Duration.ofMillis(1) : remaining;
        return WorkloadApiIdentitySource.connect(address, new WorkloadApiIdentitySource.Options(initTimeout,
                properties.getJwt().getClient().getRefreshMargin(), Duration.ofSeconds(10), api.getSvidHint(),
                api.getMaxBackoff(), properties.getJwt().getClient().getCacheSize()));
    }
}
