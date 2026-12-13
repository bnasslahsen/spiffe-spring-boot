package io.spiffe.springboot.autoconfigure.testsupport;

import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.autoconfigure.actuate.SpiffeActuatorAutoConfiguration;
import io.spiffe.springboot.autoconfigure.ssl.SpiffeSslAutoConfiguration;
import io.spiffe.springboot.autoconfigure.ssl.SpiffeSslBundle;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.workloadapi.WorkloadApiIdentitySource;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.springboot.test.autoconfigure.SpiffeTestIdentityAutoConfiguration;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests the self-signed identity that {@code spiffe-spring-boot-test} gives an application with no agent.
 *
 * @author bnasslahsen
 */
@ExtendWith(OutputCaptureExtension.class)
class SpiffeTestIdentityAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeTestIdentityAutoConfiguration.class,
                    SpiffeWorkloadApiAutoConfiguration.class, SpiffeSslAutoConfiguration.class, SslAutoConfiguration.class,
                    SpiffeActuatorAutoConfiguration.class))
            .withPropertyValues("spiffe.workload-api.known-sockets=/nonexistent/agent.sock");

    @Test
    @DisplayName("spiffe.test.identity gives the application that identity, a PKI for its trust domain and the spiffe bundle")
    void identity(CapturedOutput output) {
        this.runner.withPropertyValues("spiffe.test.identity=spiffe://example.org/orders").run(context -> {
            assertThat(context).hasSingleBean(SpiffeIdentitySource.class).hasSingleBean(TestIdentitySource.class)
                    .hasSingleBean(TestPki.class).doesNotHaveBean(WorkloadApiIdentitySource.class);
            SpiffeIdentitySource source = context.getBean(SpiffeIdentitySource.class);
            assertThat(source.spiffeId()).hasToString("spiffe://example.org/orders");
            assertThat(source.x509Bundles().getBundles()).hasSize(1);
            assertThat(context.getBean(SslBundles.class).getBundle("spiffe")).isInstanceOf(SpiffeSslBundle.class);
            assertThat(output).contains("self-signed SPIFFE test identity spiffe://example.org/orders");
        });
    }

    @Test
    @DisplayName("certificates the test issues from the PKI bean are trusted by the application's identity")
    void pkiIssuesTrustedPeers() {
        this.runner.withPropertyValues("spiffe.test.identity=spiffe://example.org/orders").run(context -> {
            TestPki pki = context.getBean(TestPki.class);
            SpiffeIdentitySource source = context.getBean(SpiffeIdentitySource.class);

            var caller = pki.issue("spiffe://example.org/billing").toX509Svid();

            var authority = source.x509Bundles().getBundleForTrustDomain(caller.getSpiffeId().getTrustDomain())
                    .getX509Authorities().iterator().next();
            caller.getChain().get(0).verify(authority.getPublicKey());
        });
    }

    @Test
    @DisplayName("without the property nothing is registered, so the module on the test classpath changes nothing by itself")
    void off() {
        this.runner.run(context -> assertThat(context).doesNotHaveBean(SpiffeIdentitySource.class)
                .doesNotHaveBean(TestPki.class));
    }

    @Test
    @DisplayName("spiffe.enabled=false wins over spiffe.test.identity")
    void disabled() {
        this.runner.withPropertyValues("spiffe.test.identity=spiffe://example.org/orders", "spiffe.enabled=false")
                .run(context -> assertThat(context).doesNotHaveBean(SpiffeIdentitySource.class));
    }

    @Test
    @DisplayName("an identity source the application defines itself is kept")
    void applicationSourceWins() {
        this.runner.withPropertyValues("spiffe.test.identity=spiffe://example.org/orders")
                .withUserConfiguration(OwnSource.class).run(context -> {
                    assertThat(context).hasSingleBean(SpiffeIdentitySource.class);
                    assertThat(context.getBean(SpiffeIdentitySource.class).spiffeId()).hasToString("spiffe://other.org/own");
                });
    }

    @Test
    @DisplayName("a value that is not a SPIFFE ID stops startup and says what was expected")
    void invalid() {
        this.runner.withPropertyValues("spiffe.test.identity=orders").run(context -> assertThat(context).hasFailed()
                .getFailure().hasStackTraceContaining("'spiffe.test.identity' must be a SPIFFE ID such as "
                        + "spiffe://example.org/my-app, but is 'orders'"));
    }

    @Configuration(proxyBeanMethods = false)
    static class OwnSource {

        @Bean
        TestIdentitySource ownSource() {
            return new TestIdentitySource(TestPki.forTrustDomain("other.org"), "spiffe://other.org/own");
        }
    }
}
