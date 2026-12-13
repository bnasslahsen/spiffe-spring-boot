package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.ssl.SpiffeSslBundle;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.ssl.NoSuchSslBundleException;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * Tests for {@link SpiffeSslAutoConfiguration}: named bundles, rotation and opt-out.
 *
 * @author bnasslahsen
 */
class SpiffeSslAutoConfigurationTest {

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeWorkloadApiAutoConfiguration.class,
                    SpiffeSslAutoConfiguration.class, SslAutoConfiguration.class))
            .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(this.pki, "spiffe://example.org/app"));

    @Test
    @DisplayName("registers the default bundle plus one per spiffe.ssl.bundles entry, each with its own allow-list")
    void namedBundles() {
        this.runner.withPropertyValues("spiffe.ssl.allowed-ids=spiffe://example.org",
                "spiffe.ssl.bundles.orders.allowed-ids=spiffe://example.org/orders").run(context -> {
                    SslBundles bundles = context.getBean(SslBundles.class);
                    assertThat(bundles.getBundleNames()).contains("spiffe", "orders");
                    assertThat(((SpiffeSslBundle) bundles.getBundle("orders")).allowed())
                            .hasToString("one of [spiffe://example.org/orders]");
                    assertThat(bundles.getBundle("spiffe").getManagers().getKeyManagers()).hasSize(1);
                    assertThat(bundles.getBundle("spiffe").getStores().getTrustStore().size()).isEqualTo(1);
                });
    }

    @Test
    @DisplayName("an empty allow-list accepts the workload's own trust domain only; * accepts a federated one too")
    void emptyAllowListIsOwnTrustDomain() {
        SpiffeId own = SpiffeId.parse("spiffe://example.org/orders");
        SpiffeId federated = SpiffeId.parse("spiffe://partner.org/orders");
        this.runner.withPropertyValues("spiffe.ssl.bundles.orders.allowed-ids=").run(context -> {
            SslBundles bundles = context.getBean(SslBundles.class);
            for (String name : List.of("spiffe", "orders")) {
                SpiffeIdMatcher allowed = ((SpiffeSslBundle) bundles.getBundle(name)).allowed();
                assertThat(allowed.matches(own)).isTrue();
                assertThat(allowed.matches(federated)).isFalse();
            }
        });
        this.runner.withPropertyValues("spiffe.ssl.allowed-ids=*").run(context -> {
            SpiffeIdMatcher allowed = ((SpiffeSslBundle) context.getBean(SslBundles.class).getBundle("spiffe")).allowed();
            assertThat(allowed.matches(federated)).isTrue();
        });
    }

    @Test
    @DisplayName("a refresh that empties a list set before keeps that list, rather than falling back to the trust domain")
    void refreshThatEmptiesKeepsTheList() {
        this.runner.withPropertyValues("spiffe.ssl.allowed-ids=spiffe://example.org/orders").run(context -> {
            SpiffeProperties.Ssl ssl = context.getBean(SpiffeProperties.class).getSsl();
            SpiffeIdMatcher allowed = ((SpiffeSslBundle) context.getBean(SslBundles.class).getBundle("spiffe")).allowed();
            ssl.setAllowedIds(List.of());
            assertThat(allowed.matches(SpiffeId.parse("spiffe://example.org/orders"))).isTrue();
            assertThat(allowed.matches(SpiffeId.parse("spiffe://example.org/billing"))).isFalse();
        });
    }

    @Test
    @DisplayName("a rotation re-registers the bundle, which is the signal Tomcat and Netty reload on")
    void rotationUpdatesBundle() {
        this.runner.run(context -> {
            SslBundles bundles = context.getBean(SslBundles.class);
            List<SslBundle> updates = new CopyOnWriteArrayList<>();
            bundles.addBundleUpdateHandler("spiffe", updates::add);
            X509Snapshot rotated = ((TestIdentitySource) context.getBean(SpiffeIdentitySource.class)).rotate();
            // Matches on the serial: a late notification for the initial snapshot may arrive first.
            await().atMost(Duration.ofSeconds(5)).until(() -> updates.stream().anyMatch(b -> serial(b)
                    .equals(rotated.leaf().getSerialNumber())));
        });
    }

    private static java.math.BigInteger serial(SslBundle bundle) {
        try {
            return ((java.security.cert.X509Certificate) bundle.getStores().getKeyStore().getCertificate("spiffe"))
                    .getSerialNumber();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    @Test
    @DisplayName("spiffe.ssl.enabled=false leaves the bundle registry alone")
    void disabled() {
        this.runner.withPropertyValues("spiffe.ssl.enabled=false")
                .run(context -> assertThatThrownBy(() -> context.getBean(SslBundles.class).getBundle("spiffe"))
                        .isInstanceOf(NoSuchSslBundleException.class));
    }
}
