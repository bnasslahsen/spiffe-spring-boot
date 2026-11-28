package io.github.springbootspiffe.autoconfigure.actuate;

import java.time.Duration;
import java.time.Instant;

import io.github.springbootspiffe.core.SpiffeIdentitySource;
import io.github.springbootspiffe.core.X509Snapshot;

import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;

/**
 * UP while the X.509 SVID has more than min-remaining left; DOWN when it is missing, expired, or rotation has stalled.
 *
 * @author bnasslahsen
 */
public class SpiffeHealthIndicator extends AbstractHealthIndicator {

	private final SpiffeIdentitySource source;

	private final Duration minRemaining;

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
		}
		else {
			builder.up();
		}
	}
}
