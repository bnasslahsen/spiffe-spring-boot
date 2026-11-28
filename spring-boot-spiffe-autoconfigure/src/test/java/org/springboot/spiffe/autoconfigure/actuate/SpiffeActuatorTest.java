package org.springboot.spiffe.autoconfigure.actuate;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springboot.spiffe.core.AbstractSpiffeIdentitySource;
import org.springboot.spiffe.core.X509Snapshot;
import org.springboot.spiffe.test.TestIdentitySource;
import org.springboot.spiffe.test.TestPki;

import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for the "spiffe" health indicator and info contributor.
 *
 * @author bnasslahsen
 */
class SpiffeActuatorTest {

	private final TestPki pki = TestPki.forTrustDomain("example.org");

	@Test
	@DisplayName("UP with the SPIFFE ID, source and trust domains while the SVID is fresh")
	void up() {
		Health health = new SpiffeHealthIndicator(new TestIdentitySource(this.pki, "spiffe://example.org/a"),
				Duration.ofMinutes(5)).health();
		assertThat(health.getStatus()).isEqualTo(Status.UP);
		assertThat(health.getDetails()).containsEntry("spiffeId", "spiffe://example.org/a")
				.containsEntry("source", "test").containsEntry("trustDomains", List.of("example.org"));
	}

	@Test
	@DisplayName("DOWN when the SVID is inside the threshold, which means rotation has stalled")
	void stalled() {
		Instant now = Instant.now();
		X509Snapshot nearlyExpired = new X509Snapshot(
				this.pki.issue("spiffe://example.org/a", now.minus(Duration.ofHours(1)), now.plus(Duration.ofMinutes(1)))
						.toX509Svid(), X509BundleSet.of(List.of(this.pki.bundle())), now);
		AbstractSpiffeIdentitySource source = new AbstractSpiffeIdentitySource(Duration.ofMinutes(1)) {
			{
				publishX509(nearlyExpired);
			}

			@Override
			protected JwtSvid doFetchJwtSvid(String audience, String... extra) {
				throw new UnsupportedOperationException();
			}

			@Override
			public String sourceType() {
				return "test";
			}

			@Override
			public void close() {
			}
		};
		Health health = new SpiffeHealthIndicator(source, Duration.ofMinutes(5)).health();
		assertThat(health.getStatus()).isEqualTo(Status.DOWN);
		assertThat(health.getDetails().get("reason").toString()).contains("rotation has stalled");
	}

	@Test
	@DisplayName("info carries identity and validity, never key material")
	@SuppressWarnings("unchecked")
	void info() {
		Info.Builder builder = new Info.Builder();
		new SpiffeInfoContributor(new TestIdentitySource(this.pki, "spiffe://example.org/a")).contribute(builder);
		Map<String, Object> spiffe = (Map<String, Object>) builder.build().getDetails().get("spiffe");
		assertThat(spiffe).containsKeys("spiffeId", "source", "notBefore", "expiresAt", "trustDomains")
				.doesNotContainKeys("privateKey", "token");
	}
}
