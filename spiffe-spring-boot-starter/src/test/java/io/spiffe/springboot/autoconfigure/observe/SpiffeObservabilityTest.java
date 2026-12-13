package io.spiffe.springboot.autoconfigure.observe;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.AbstractSpiffeIdentitySource;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.observe.SpiffeSvidRotatedEvent;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.springboot.web.SpiffePeerDenial;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.micrometer.metrics.autoconfigure.CompositeMeterRegistryAutoConfiguration;
import org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration;
import org.springframework.boot.micrometer.metrics.autoconfigure.export.simple.SimpleMetricsExportAutoConfiguration;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * Tests the rotation event and the meters.
 *
 * @author bnasslahsen
 */
class SpiffeObservabilityTest {

    static final TestPki PKI = TestPki.forTrustDomain("example.org");

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeObservabilityAutoConfiguration.class))
            .withUserConfiguration(Source.class);

    @Test
    @DisplayName("a rotation publishes one SpiffeSvidRotatedEvent with the new SVID, and counts one rotation")
    void rotation() {
        this.runner.withUserConfiguration(Events.class).run(context -> {
            TestIdentitySource source = context.getBean(TestIdentitySource.class);
            SimpleMeterRegistry registry = bound(context.getBean(SpiffeMetrics.class));
            assertThat(registry.get(SpiffeMetrics.SVID_ROTATIONS).counter().count()).isZero();

            X509Snapshot rotated = source.rotate();

            Events events = context.getBean(Events.class);
            await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> assertThat(events.received).hasSize(1));
            assertThat(events.received.get(0).getSnapshot()).isSameAs(rotated);
            assertThat(events.received.get(0).getSpiffeId()).hasToString("spiffe://example.org/app");
            assertThat(events.received.get(0).getExpiresAt()).isEqualTo(rotated.expiresAt());
            assertThat(registry.get(SpiffeMetrics.SVID_ROTATIONS).counter().count()).isEqualTo(1);
        });
    }

    @Test
    @DisplayName("an update that only changes the trust bundles is not a rotation")
    void bundleOnlyUpdate() {
        this.runner.withUserConfiguration(Events.class).run(context -> {
            Republishing source = new Republishing(context.getBean(TestIdentitySource.class).snapshot());
            Events events = context.getBean(Events.class);
            SpiffeEventPublisher publisher = new SpiffeEventPublisher(source, context);

            X509Snapshot current = source.snapshot();
            publisher.onX509Update(new X509Snapshot(current.svid(), X509BundleSet.of(List.of(PKI.bundle())), current.receivedAt()));

            assertThat(events.received).isEmpty();
            source.close();
        });
    }

    @Test
    @DisplayName("the gauge reads the seconds left on the current SVID")
    void remaining() {
        this.runner.run(context -> {
            TestIdentitySource source = context.getBean(TestIdentitySource.class);
            SimpleMeterRegistry registry = bound(context.getBean(SpiffeMetrics.class));

            double remaining = registry.get(SpiffeMetrics.SVID_REMAINING).gauge().value();

            double expected = Duration.between(java.time.Instant.now(), source.snapshot().expiresAt()).toSeconds();
            assertThat(remaining).isBetween(expected - 5, expected + 5).isPositive();
        });
    }

    @Test
    @DisplayName("a JWT-SVID request to the backend is timed once; the cached one that follows is not")
    void jwtFetchTimer() {
        this.runner.run(context -> {
            TestIdentitySource source = context.getBean(TestIdentitySource.class);
            SimpleMeterRegistry registry = bound(context.getBean(SpiffeMetrics.class));

            source.fetchJwtSvid("orders");
            source.fetchJwtSvid("orders");

            await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> assertThat(
                    registry.get(SpiffeMetrics.JWT_SVID_FETCH).tag("outcome", "success").timer().count()).isEqualTo(1));
            assertThat(source.jwtFetches()).isEqualTo(1);
        });
    }

    @Test
    @DisplayName("a refused JWT-SVID is timed with outcome=failure and a source error is counted")
    void failures() {
        Republishing source = new Republishing(new TestIdentitySource(PKI, "spiffe://example.org/app").snapshot());
        SpiffeMetrics metrics = new SpiffeMetrics(source);
        SimpleMeterRegistry registry = bound(metrics);

        assertThatThrownBy(() -> source.fetchJwtSvid("orders")).isInstanceOf(IllegalStateException.class);
        source.error(new IllegalStateException("watch broke"));

        await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> {
            assertThat(registry.get(SpiffeMetrics.JWT_SVID_FETCH).tag("outcome", "failure").timer().count()).isEqualTo(1);
            assertThat(registry.get(SpiffeMetrics.SOURCE_ERRORS).counter().count()).isEqualTo(1);
        });
        source.close();
    }

    @Test
    @DisplayName("refused requests are counted by status and mode, without the caller or the path as a tag")
    void peerDenied() {
        this.runner.run(context -> {
            SpiffeMetrics metrics = context.getBean(SpiffeMetrics.class);
            SimpleMeterRegistry registry = bound(metrics);

            metrics.onDenied(new SpiffePeerDenial(403, SpiffeId.parse("spiffe://example.org/mallory"), "GET", "/orders",
                    true, "refused"));
            metrics.onDenied(new SpiffePeerDenial(403, SpiffeId.parse("spiffe://example.org/eve"), "GET", "/stock", true,
                    "refused"));
            metrics.onDenied(new SpiffePeerDenial(401, null, "GET", "/orders", true, "no SVID"));
            metrics.onDenied(new SpiffePeerDenial(403, SpiffeId.parse("spiffe://example.org/eve"), "GET", "/stock", false,
                    "refused"));

            assertThat(registry.get(SpiffeMetrics.PEER_DENIED).tags("status", "403", "mode", "enforce").counter().count())
                    .isEqualTo(2);
            assertThat(registry.get(SpiffeMetrics.PEER_DENIED).tags("status", "401", "mode", "enforce").counter().count())
                    .isEqualTo(1);
            assertThat(registry.get(SpiffeMetrics.PEER_DENIED).tags("status", "403", "mode", "audit").counter().count())
                    .isEqualTo(1);
            assertThat(registry.find(SpiffeMetrics.PEER_DENIED).counters()).hasSize(3);
        });
    }

    @Test
    @DisplayName("Spring Boot binds the meters to the application's MeterRegistry without any application code")
    void boundBySpringBoot() {
        this.runner.withConfiguration(AutoConfigurations.of(MetricsAutoConfiguration.class,
                CompositeMeterRegistryAutoConfiguration.class, SimpleMetricsExportAutoConfiguration.class)).run(context -> {
                    MeterRegistry registry = context.getBean(MeterRegistry.class);

                    context.getBean(TestIdentitySource.class).rotate();

                    assertThat(registry.get(SpiffeMetrics.SVID_REMAINING).gauge().value()).isPositive();
                    await().atMost(Duration.ofSeconds(5)).untilAsserted(
                            () -> assertThat(registry.get(SpiffeMetrics.SVID_ROTATIONS).counter().count()).isEqualTo(1));
                });
    }

    @Test
    @DisplayName("no meters without Micrometer; the event is still published")
    void metricsOptional() {
        this.runner.withClassLoader(new FilteredClassLoader(MeterRegistry.class.getPackageName()))
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean("spiffeMetrics")
                        .hasSingleBean(SpiffeEventPublisher.class));
    }

    @Test
    @DisplayName("nothing is registered without an identity source")
    void noSource() {
        new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(SpiffeObservabilityAutoConfiguration.class))
                .run(context -> assertThat(context).doesNotHaveBean(SpiffeMetrics.class)
                        .doesNotHaveBean(SpiffeEventPublisher.class));
    }

    private static SimpleMeterRegistry bound(SpiffeMetrics metrics) {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        metrics.bindTo(registry);
        return registry;
    }

    @Configuration(proxyBeanMethods = false)
    static class Source {

        @Bean
        TestIdentitySource source() {
            return new TestIdentitySource(PKI, "spiffe://example.org/app");
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Events implements ApplicationListener<SpiffeSvidRotatedEvent> {

        final List<SpiffeSvidRotatedEvent> received = new CopyOnWriteArrayList<>();

        @Override
        public void onApplicationEvent(SpiffeSvidRotatedEvent event) {
            this.received.add(event);
        }
    }

    /** A source whose backend refuses JWT-SVIDs and that can report an error. */
    static final class Republishing extends AbstractSpiffeIdentitySource implements SpiffeIdentitySource {

        Republishing(X509Snapshot snapshot) {
            super(Duration.ofMinutes(1));
            publishX509(snapshot);
        }

        void error(Throwable error) {
            publishError(error);
        }

        @Override
        protected JwtSvid doFetchJwtSvid(String audience, String... extraAudiences) {
            throw new IllegalStateException("refused");
        }

        @Override
        public String sourceType() {
            return "test";
        }

        @Override
        public void close() {
            shutdownNotifier();
        }
    }
}
