package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.actuate.SpiffeHealthIndicator;
import io.spiffe.springboot.autoconfigure.actuate.SpiffeActuatorAutoConfiguration;
import io.spiffe.springboot.autoconfigure.jwt.SpiffeJwtClientAutoConfiguration;
import io.spiffe.springboot.autoconfigure.ssl.SpiffeSslAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.workloadapi.WorkloadApiIdentitySource;
import io.spiffe.springboot.jwt.SpiffeJwtClientHttpRequestInterceptor;
import io.spiffe.springboot.ssl.SpiffeSslBundleRegistrar;
import io.spiffe.springboot.test.internal.FakeWorkloadApiServer;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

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
                    SpiffeIdentityRequiredAutoConfiguration.class, SpiffeSslAutoConfiguration.class, SslAutoConfiguration.class, SpiffeJwtClientAutoConfiguration.class,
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
    @DisplayName("SPIFFE_ENDPOINT_SOCKET is honoured, exactly as Workload API deployments export it")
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

    @Test
    @DisplayName("a required Workload API with no socket fails startup instead of starting without SPIFFE")
    void requiredWithoutSocket() {
        this.runner.withPropertyValues("spiffe.workload-api.required=true", "spiffe.workload-api.init-timeout=300ms")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .hasMessageContaining("spiffe.workload-api.required=true")
                            .hasMessageContaining("/nonexistent/agent.sock");
                });
    }

    @Test
    @DisplayName("a required Workload API waits for a socket that is mounted after startup began")
    void requiredWaitsForTheSocket() throws Exception {
        Path link = Files.createTempDirectory("spiffe-late").resolve("agent.sock");
        ScheduledExecutorService mount = Executors.newSingleThreadScheduledExecutor();
        ScheduledFuture<Path> mounted = mount.schedule(() -> Files.createSymbolicLink(link, this.agent.socketPath()), 400,
                TimeUnit.MILLISECONDS);
        try {
            this.runner.withPropertyValues("spiffe.workload-api.required=true", "spiffe.workload-api.known-sockets=" + link)
                    .run(context -> assertThat(context.getBean(SpiffeIdentitySource.class).spiffeId()).hasToString(ALICE));
        } finally {
            mounted.get(5, TimeUnit.SECONDS);
            mount.shutdown();
            Files.deleteIfExists(link);
        }
    }

    @Test
    @DisplayName("an allow-list with no identity to enforce it fails startup and names the setting")
    void restrictionWithoutIdentity() {
        this.runner.withPropertyValues("spiffe.mtls.server.allowed-ids=spiffe://example.org/bob").run(context -> {
            assertThat(context).hasFailed();
            Throwable cause = context.getStartupFailure();
            assertThat(cause).rootCause().isInstanceOf(SpiffeIdentityRequiredException.class)
                    .hasMessageContaining("spiffe.mtls.server.allowed-ids");
            FailureAnalysis analysis = new SpiffeIdentityRequiredFailureAnalyzer().analyze(cause);
            assertThat(analysis.getDescription()).contains("spiffe.mtls.server.allowed-ids");
            assertThat(analysis.getAction()).contains("spiffe.workload-api.required=false");
        });
    }

    @Test
    @DisplayName("an application-defined SpiffeAuthorizationPolicy also fails startup when no identity enforces it")
    void policyBeanWithoutIdentity() {
        ApplicationContextRunner withPolicy = this.runner.withBean("ordersPolicy", SpiffeAuthorizationPolicy.class,
                () -> request -> SpiffeAuthorizationPolicy.Decision.deny("no"));
        withPolicy.run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().isInstanceOf(SpiffeIdentityRequiredException.class)
                    .hasMessageContaining("the SpiffeAuthorizationPolicy bean 'ordersPolicy'");
        });
        withPolicy.withPropertyValues("spiffe.workload-api.required=false")
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    @DisplayName("rules per path and a named bundle's allow-list also fail startup when no identity enforces them")
    void rulesAndNamedBundlesWithoutIdentity() {
        this.runner.withPropertyValues("spiffe.mtls.server.rules[0].paths=/admin/**",
                "spiffe.mtls.server.rules[0].allowed-ids=spiffe://example.org/ops").run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().isInstanceOf(SpiffeIdentityRequiredException.class)
                            .hasMessageContaining("spiffe.mtls.server.rules");
                });
        this.runner.withPropertyValues("spiffe.ssl.bundles.billing.allowed-ids=spiffe://example.org/billing").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().isInstanceOf(SpiffeIdentityRequiredException.class)
                    .hasMessageContaining("spiffe.ssl.bundles.billing.allowed-ids");
        });
        this.runner.withPropertyValues("spiffe.mtls.server.rules[0].paths=/admin/**",
                "spiffe.mtls.server.rules[0].allowed-ids=spiffe://example.org/ops",
                "spiffe.workload-api.required=false").run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    @DisplayName("a required Workload API shares one init-timeout between the socket wait and the SVID wait")
    void requiredSharesOneTimeout() throws Exception {
        FakeWorkloadApiServer silent = FakeWorkloadApiServer.unixSocket();
        Path link = Files.createTempDirectory("spiffe-late").resolve("agent.sock");
        ScheduledExecutorService mount = Executors.newSingleThreadScheduledExecutor();
        ScheduledFuture<Path> mounted = mount.schedule(() -> Files.createSymbolicLink(link, silent.socketPath()), 1500,
                TimeUnit.MILLISECONDS);
        long start = System.nanoTime();
        try {
            this.runner.withPropertyValues("spiffe.workload-api.required=true", "spiffe.workload-api.init-timeout=2s",
                    "spiffe.workload-api.known-sockets=" + link).run(context -> assertThat(context).hasFailed());
            // Two separate budgets would take 1.5 s plus a full 2 s.
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(3));
        } finally {
            mounted.get(5, TimeUnit.SECONDS);
            mount.shutdown();
            Files.deleteIfExists(link);
            silent.close();
        }
    }

    @Test
    @DisplayName("spiffe.workload-api.required=false starts without SPIFFE even when an allow-list is configured")
    void notRequired() {
        this.runner.withPropertyValues("spiffe.mtls.server.allowed-ids=spiffe://example.org/bob",
                "spiffe.jwt.resource-server.audiences=orders", "spiffe.workload-api.required=false").run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(SpiffeIdentitySource.class);
                });
    }

    @Test
    @DisplayName("an allow-list with an identity source starts normally")
    void restrictionWithIdentity() {
        this.runner.withPropertyValues("spiffe.workload-api.socket=" + this.agent.address(),
                "spiffe.ssl.allowed-ids=spiffe://example.org/bob").run(context -> assertThat(context).hasNotFailed());
    }
}
