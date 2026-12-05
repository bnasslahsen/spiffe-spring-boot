package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.autoconfigure.actuate.SpiffeActuatorAutoConfiguration;
import io.spiffe.springboot.autoconfigure.jwt.SpiffeJwtClientAutoConfiguration;
import io.spiffe.springboot.autoconfigure.jwt.SpiffeResourceServerAutoConfiguration;
import io.spiffe.springboot.autoconfigure.security.SpiffeSecurityAutoConfiguration;
import io.spiffe.springboot.autoconfigure.ssl.SpiffeSslAutoConfiguration;
import io.spiffe.springboot.autoconfigure.ssl.SpiffeSslBundleRegistrar;
import io.spiffe.springboot.autoconfigure.web.SpiffeWebAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.security.oauth2.jwt.JwtDecoder;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that {@code spiffe.enabled=false} switches off every SPIFFE auto-configuration, even with an identity source.
 *
 * @author bnasslahsen
 */
class SpiffeEnabledSwitchTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeWorkloadApiAutoConfiguration.class,
                    SpiffeSslAutoConfiguration.class, SslAutoConfiguration.class,
                    SpiffeResourceServerAutoConfiguration.class, SpiffeJwtClientAutoConfiguration.class,
                    SpiffeWebAutoConfiguration.class, SpiffeSecurityAutoConfiguration.class,
                    SpiffeActuatorAutoConfiguration.class))
            .withBean(SpiffeIdentitySource.class,
                    () -> new TestIdentitySource(TestPki.forTrustDomain("example.org"), "spiffe://example.org/app"))
            .withPropertyValues("spiffe.jwt.resource-server.audiences=orders");

    private static final List<Class<?>> GATED = List.of(SpiffeSslAutoConfiguration.class,
            SpiffeResourceServerAutoConfiguration.class, SpiffeJwtClientAutoConfiguration.class,
            SpiffeWebAutoConfiguration.class, SpiffeSecurityAutoConfiguration.class,
            SpiffeActuatorAutoConfiguration.class);

    @Test
    @DisplayName("with an application-defined identity source, every SPIFFE auto-configuration applies by default")
    void onByDefault() {
        this.runner.run(context -> {
            GATED.forEach(type -> assertThat(context).as(type.getSimpleName()).hasSingleBean(type));
            assertThat(context).hasSingleBean(SpiffeSslBundleRegistrar.class);
            assertThat(context).hasSingleBean(JwtDecoder.class);
        });
    }

    @Test
    @DisplayName("spiffe.enabled=false switches every SPIFFE auto-configuration off, whoever defined the identity source")
    void masterSwitch() {
        this.runner.withPropertyValues("spiffe.enabled=false").run(context -> {
            GATED.forEach(type -> assertThat(context).as(type.getSimpleName()).doesNotHaveBean(type));
            assertThat(context).doesNotHaveBean(SpiffeSslBundleRegistrar.class);
            assertThat(context).doesNotHaveBean(JwtDecoder.class);
        });
    }
}
