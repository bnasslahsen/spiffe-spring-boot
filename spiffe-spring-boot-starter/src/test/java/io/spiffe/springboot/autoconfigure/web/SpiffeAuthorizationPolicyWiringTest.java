package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import io.spiffe.springboot.web.SpiffePeerWebFilter;
import io.spiffe.springboot.web.SpiffeRuleAuthorizationPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.core.NestedExceptionUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests which {@link SpiffeAuthorizationPolicy} the web auto-configuration gives the peer filters.
 *
 * @author bnasslahsen
 */
class SpiffeAuthorizationPolicyWiringTest {

    private static final TestPki PKI = TestPki.forTrustDomain("example.org");

    private static final AutoConfigurations AUTO_CONFIGURATIONS = AutoConfigurations
            .of(SpiffeWorkloadApiAutoConfiguration.class, SpiffeWebAutoConfiguration.class);

    private final WebApplicationContextRunner servlet = new WebApplicationContextRunner()
            .withConfiguration(AUTO_CONFIGURATIONS)
            .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(PKI, "spiffe://example.org/app"));

    private final ReactiveWebApplicationContextRunner reactive = new ReactiveWebApplicationContextRunner()
            .withConfiguration(AUTO_CONFIGURATIONS)
            .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(PKI, "spiffe://example.org/app"));

    @Test
    @DisplayName("the policy is built from the properties, and enforces only when a list or a rule is set")
    void fromProperties() {
        this.servlet.run(context -> assertThat(context.getBean(SpiffeRuleAuthorizationPolicy.class).isEnforcing())
                .isFalse());
        this.servlet.withPropertyValues("spiffe.mtls.server.rules[0].paths=/admin/**",
                "spiffe.mtls.server.rules[0].methods=POST,DELETE",
                "spiffe.mtls.server.rules[0].allowed-ids=spiffe://example.org/ns/ops/*")
                .run(context -> assertThat(context.getBean(SpiffeRuleAuthorizationPolicy.class).isEnforcing())
                        .isTrue());
        this.reactive.withPropertyValues("spiffe.mtls.server.allowed-ids=spiffe://example.org")
                .run(context -> assertThat(context.getBean(SpiffeRuleAuthorizationPolicy.class).isEnforcing())
                        .isTrue());
    }

    @Test
    @DisplayName("an application's policy bean replaces the starter's, in servlet and in reactive applications")
    void applicationPolicy() {
        SpiffeAuthorizationPolicy mine = request -> SpiffeAuthorizationPolicy.Decision.deny("closed");

        this.servlet.withBean(SpiffeAuthorizationPolicy.class, () -> mine).run(context -> {
            assertThat(context).hasSingleBean(SpiffeAuthorizationPolicy.class)
                    .doesNotHaveBean(SpiffeRuleAuthorizationPolicy.class);
            assertThat(context).hasBean("spiffePeerAuthorizationFilter");
        });
        this.reactive.withBean(SpiffeAuthorizationPolicy.class, () -> mine).run(context -> {
            assertThat(context).hasSingleBean(SpiffeAuthorizationPolicy.class)
                    .doesNotHaveBean(SpiffeRuleAuthorizationPolicy.class);
            assertThat(context).hasSingleBean(SpiffePeerWebFilter.class);
        });
    }

    @Test
    @DisplayName("a rule without an allowed ID or without a path fails startup")
    void invalidRule() {
        this.servlet.withPropertyValues("spiffe.mtls.server.rules[0].paths=/admin/**").run(context -> {
            assertThat(context).hasFailed();
            assertThat(NestedExceptionUtils.getMostSpecificCause(context.getStartupFailure()))
                    .hasMessageContaining("at least one allowed SPIFFE ID");
        });
        this.reactive.withPropertyValues("spiffe.mtls.server.rules[0].allowed-ids=spiffe://example.org").run(context -> {
            assertThat(context).hasFailed();
            assertThat(NestedExceptionUtils.getMostSpecificCause(context.getStartupFailure()))
                    .hasMessageContaining("at least one path");
        });
    }

    @Test
    @DisplayName("an application that is not a web application gets no policy")
    void notAWebApplication() {
        new ApplicationContextRunner().withConfiguration(AUTO_CONFIGURATIONS)
                .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(PKI, "spiffe://example.org/app"))
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(SpiffeAuthorizationPolicy.class));
    }
}
