package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.autoconfigure.actuate.SpiffeActuatorAutoConfiguration;
import io.spiffe.springboot.autoconfigure.actuate.SpiffeHealthIndicator;
import io.spiffe.springboot.autoconfigure.jwt.SpiffeJwtClientAutoConfiguration;
import io.spiffe.springboot.autoconfigure.jwt.SpiffeJwtClientHttpRequestInterceptor;
import io.spiffe.springboot.autoconfigure.ssl.SpiffeSslAutoConfiguration;
import io.spiffe.springboot.autoconfigure.ssl.SpiffeSslBundleRegistrar;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.workloadapi.WorkloadApiIdentitySource;
import io.spiffe.springboot.test.FakeWorkloadApiServer;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffeWorkloadApiAutoConfiguration}: socket resolution and identity source creation.
 *
 * @author bnasslahsen
 */
class SpiffeWorkloadApiAutoConfigurationTest {

    private static final String ALICE = "spiffe://example.org/ns/demo/sa/alice";

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeWorkloadApiAutoConfiguration.class,
                    SpiffeSslAutoConfiguration.class, SslAutoConfiguration.class, SpiffeJwtClientAutoConfiguration.class,
                    SpiffeActuatorAutoConfiguration.class))
            .withPropertyValues("spiffe.workload-api.known-sockets=/nonexistent/agent.sock");

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    private FakeWorkloadApiServer agent;

    @BeforeEach
    void startAgent() {
        this.agent = FakeWorkloadApiServer.unixSocket();
        this.agent.pushX509(this.pki, ALICE);
    }

    @AfterEach
    void stopAgent() {
        this.agent.close();
    }

    @Test
    @DisplayName("with no socket anywhere, nothing is contributed and the app starts as before")
    void noSocketNoBeans() {
        this.runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(SpiffeIdentitySource.class);
            assertThat(context).doesNotHaveBean(SpiffeSslBundleRegistrar.class);
            assertThat(context.getBean(SslBundles.class).getBundleNames()).doesNotContain("spiffe");
        });
    }

    @Test
    @DisplayName("an explicit socket wires the identity source, the spiffe SSL bundle, the JWT interceptor and health")
    void explicitSocket() {
        this.runner.withPropertyValues("spiffe.workload-api.socket=" + this.agent.address()).run(context -> {
            assertThat(context).hasSingleBean(WorkloadApiIdentitySource.class);
            assertThat(context.getBean(SpiffeIdentitySource.class).spiffeId()).hasToString(ALICE);
            assertThat(context.getBean(SslBundles.class).getBundle("spiffe").getStores().getKeyStore().containsAlias("spiffe"))
                    .isTrue();
            assertThat(context).hasSingleBean(SpiffeJwtClientHttpRequestInterceptor.class);
            assertThat(context).hasSingleBean(SpiffeHealthIndicator.class);
        });
    }

    @Test
    @DisplayName("SPIFFE_ENDPOINT_SOCKET is honoured, exactly as SPIRE and swa-agent deployments export it")
    void endpointSocketEnv() {
        this.runner.withPropertyValues("SPIFFE_ENDPOINT_SOCKET=" + this.agent.address()).run(context -> {
            assertThat(context.getBean(SpiffeIdentitySource.class).spiffeId()).hasToString(ALICE);
        });
    }

    @Test
    @DisplayName("a socket found at a well-known path is used with no configuration at all")
    void knownSocket() {
        this.runner.withPropertyValues("spiffe.workload-api.known-sockets=/nonexistent.sock," + this.agent.socketPath())
                .run(context -> assertThat(context.getBean(SpiffeIdentitySource.class).spiffeId()).hasToString(ALICE));
    }

    @Test
    @DisplayName("spiffe.enabled=false turns everything off even when a socket exists")
    void disabled() {
        this.runner.withPropertyValues("spiffe.enabled=false", "spiffe.workload-api.socket=" + this.agent.address())
                .run(context -> assertThat(context).doesNotHaveBean(SpiffeIdentitySource.class));
    }

    @Test
    @DisplayName("a user-supplied identity source wins, and the integrations build on it")
    void userSource() {
        this.runner.withPropertyValues("spiffe.workload-api.socket=" + this.agent.address())
                .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(this.pki, "spiffe://example.org/custom"))
                .run(context -> {
                    assertThat(context).doesNotHaveBean(WorkloadApiIdentitySource.class);
                    assertThat(context.getBean(SpiffeIdentitySource.class).spiffeId()).hasToString("spiffe://example.org/custom");
                    assertThat(context.getBean(SslBundles.class).getBundleNames()).contains("spiffe");
                });
    }

    @Test
    @DisplayName("an agent that never answers fails startup with an actionable message")
    void agentNotAnswering() {
        FakeWorkloadApiServer silent = FakeWorkloadApiServer.unixSocket();
        try {
            this.runner.withPropertyValues("spiffe.workload-api.socket=" + silent.address(),
                    "spiffe.workload-api.init-timeout=300ms").run(context -> {
                        assertThat(context).hasFailed();
                        assertThat(context.getStartupFailure()).rootCause().hasMessageContaining("no X.509 SVID");
                    });
        } finally {
            silent.close();
        }
    }
}
