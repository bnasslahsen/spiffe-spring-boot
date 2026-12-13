package io.spiffe.springboot.autoconfigure.actuate;

import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.springboot.actuate.SpiffeHealthIndicator;
import io.spiffe.springboot.actuate.SpiffeInfoContributor;
import io.spiffe.springboot.core.AbstractSpiffeIdentitySource;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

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
        Health health = new SpiffeHealthIndicator(sourceWith(Duration.ofHours(1), Duration.ofMinutes(1)),
                Duration.ofMinutes(5)).health();
        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(health.getDetails().get("reason").toString()).contains("rotation has stalled");
    }

    @Test
    @DisplayName("a ratio threshold follows the SVID's lifetime: a 6-minute SVID with 3 minutes left is UP")
    void ratioShortLived() {
        SpiffeIdentitySource source = sourceWith(Duration.ofMinutes(3), Duration.ofMinutes(3));
        assertThat(new SpiffeHealthIndicator(source, 0.2).health().getStatus()).isEqualTo(Status.UP);
        assertThat(new SpiffeHealthIndicator(source, Duration.ofMinutes(5)).health().getStatus()).isEqualTo(Status.DOWN);
    }

    @Test
    @DisplayName("a ratio threshold reports DOWN once less than that share of the lifetime is left")
    void ratioStalled() {
        Health health = new SpiffeHealthIndicator(sourceWith(Duration.ofMinutes(54), Duration.ofMinutes(6)), 0.2).health();
        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(health.getDetails().get("reason").toString()).contains("PT12M").contains("rotation has stalled");
    }

    @Test
    @DisplayName("the indicator uses the ratio by default and spiffe.health.min-remaining when it is set")
    void thresholdFromProperties() {
        ApplicationContextRunner runner = new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SpiffeActuatorAutoConfiguration.class))
                .withBean(SpiffeIdentitySource.class, () -> sourceWith(Duration.ofMinutes(3), Duration.ofMinutes(3)));
        runner.run(context -> assertThat(context.getBean(SpiffeHealthIndicator.class).health().getStatus())
                .isEqualTo(Status.UP));
        runner.withPropertyValues("spiffe.health.min-remaining=5m")
                .run(context -> assertThat(context.getBean(SpiffeHealthIndicator.class).health().getStatus())
                        .isEqualTo(Status.DOWN));
    }

    private SpiffeIdentitySource sourceWith(Duration age, Duration remaining) {
        Instant now = Instant.now();
        X509Snapshot snapshot = new X509Snapshot(
                this.pki.issue("spiffe://example.org/a", now.minus(age), now.plus(remaining))
                        .toX509Svid(), X509BundleSet.of(List.of(this.pki.bundle())), now);
        return new AbstractSpiffeIdentitySource(Duration.ofMinutes(1)) {
            {
                publishX509(snapshot);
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
                // Nothing to release in this stub.
            }
        };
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
