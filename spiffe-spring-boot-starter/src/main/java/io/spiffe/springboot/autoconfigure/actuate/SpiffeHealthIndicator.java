package io.spiffe.springboot.autoconfigure.actuate;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * UP while the X.509 SVID has more than the threshold left; DOWN when it is missing, expired, or rotation has stalled.
 * <p>
 * The threshold is either a fixed duration or a fraction of the SVID's lifetime, measured from the leaf certificate's
 * {@code notBefore} to its {@code notAfter}.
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

    private final double minRemainingRatio;

    /**
     * Creates a health indicator with a fixed threshold.
     *
     * @param source       the workload's identity source
     * @param minRemaining the minimum remaining SVID validity under which the indicator reports DOWN
     * @throws NullPointerException if {@code minRemaining} is {@code null}
     */
    public SpiffeHealthIndicator(SpiffeIdentitySource source, Duration minRemaining) {
        this(source, Objects.requireNonNull(minRemaining, "minRemaining"), 0);
    }

    /**
     * Creates a health indicator whose threshold is a fraction of each SVID's lifetime.
     *
     * @param source            the workload's identity source
     * @param minRemainingRatio the fraction of the SVID's lifetime under which the indicator reports DOWN
     * @throws IllegalArgumentException if {@code minRemainingRatio} is not between 0 and 1
     */
    public SpiffeHealthIndicator(SpiffeIdentitySource source, double minRemainingRatio) {
        this(source, null, minRemainingRatio);
    }

    private SpiffeHealthIndicator(SpiffeIdentitySource source, Duration minRemaining, double minRemainingRatio) {
        super("SPIFFE identity check failed");
        if (!(minRemainingRatio >= 0 && minRemainingRatio <= 1)) {
            throw new IllegalArgumentException("the minimum remaining ratio must be between 0 and 1, got " + minRemainingRatio);
        }
        this.source = source;
        this.minRemaining = minRemaining;
        this.minRemainingRatio = minRemainingRatio;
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
        Duration threshold = threshold(snapshot);
        if (remaining.compareTo(threshold) < 0) {
            builder.down().withDetail("reason", remaining.isNegative() ? "X.509 SVID expired"
                    : "X.509 SVID expires in " + remaining + ", under the " + threshold + " threshold — rotation has stalled");
        } else {
            builder.up();
        }
    }

    private Duration threshold(X509Snapshot snapshot) {
        if (this.minRemaining != null) {
            return this.minRemaining;
        }
        long lifetimeMillis = Duration.between(snapshot.issuedAt(), snapshot.expiresAt()).toMillis();
        return Duration.ofMillis(Math.round(lifetimeMillis * this.minRemainingRatio));
    }
}
