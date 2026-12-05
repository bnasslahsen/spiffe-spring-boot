package io.spiffe.springboot.autoconfigure.actuate;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;

import java.time.Duration;
import java.time.Instant;

/**
 * UP while the X.509 SVID has more than min-remaining left; DOWN when it is missing, expired, or rotation has stalled.
 * <p>
 * The health details report the workload's SPIFFE ID, the source type, the SVID expiry and the sorted names of the
 * trust domains in the X.509 bundle set. When the remaining validity is under the threshold, the status is DOWN with a
 * {@code reason} detail. When no SVID is available, {@link SpiffeIdentitySource#snapshot()} throws and
 * {@link AbstractHealthIndicator} reports DOWN with the exception as the error detail.
 *
 * @author bnasslahsen
 */
public class SpiffeHealthIndicator extends AbstractHealthIndicator {

    private final SpiffeIdentitySource source;

    private final Duration minRemaining;

    /**
     * Creates a health indicator for the given identity source.
     *
     * @param source       the workload's identity source
     * @param minRemaining the minimum remaining SVID validity under which the indicator reports DOWN
     */
    public SpiffeHealthIndicator(SpiffeIdentitySource source, Duration minRemaining) {
        super("SPIFFE identity check failed");
        this.source = source;
        this.minRemaining = minRemaining;
    }

    @Override
    protected void doHealthCheck(Health.Builder builder) {
        X509Snapshot snapshot = this.source.snapshot();
        Instant expiresAt = snapshot.expiresAt();
        Duration remaining = Duration.between(Instant.now(), expiresAt);
        builder.withDetail("spiffeId", snapshot.svid().getSpiffeId().toString())
                .withDetail("source", this.source.sourceType())
                .withDetail("expiresAt", expiresAt.toString())
                .withDetail("trustDomains", snapshot.bundles().getBundles().keySet().stream().map(Object::toString).sorted().toList());
        if (remaining.compareTo(this.minRemaining) < 0) {
            builder.down().withDetail("reason", remaining.isNegative() ? "X.509 SVID expired"
                    : "X.509 SVID expires in " + remaining + ", under the " + this.minRemaining + " threshold — rotation has stalled");
        } else {
            builder.up();
        }
    }
}
