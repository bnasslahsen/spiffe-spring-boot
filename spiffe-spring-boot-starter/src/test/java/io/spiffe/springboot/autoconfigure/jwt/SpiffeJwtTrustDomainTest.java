package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.springboot.core.SpiffeIdentityListener;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.jwt.SpiffeJwtValidator;
import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests which trust domains {@code spiffe.jwt.resource-server.allowed-ids} accepts when the agent federates.
 *
 * @author bnasslahsen
 */
class SpiffeJwtTrustDomainTest {

    private final TestIdentitySource identity = new TestIdentitySource(TestPki.forTrustDomain("example.org"),
            "spiffe://example.org/api");

    private final JwtMinter partner = new JwtMinter("partner.org");

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeResourceServerAutoConfiguration.class))
            .withBean(SpiffeIdentitySource.class, () -> new Federated(this.identity, this.partner))
            .withPropertyValues("spiffe.jwt.resource-server.audiences=orders");

    @Test
    @DisplayName("an empty allow-list accepts JWT-SVIDs from the workload's own trust domain only; * also a federated one")
    void emptyAllowListIsOwnTrustDomain() {
        String own = this.identity.minter().mint("spiffe://example.org/client", List.of("orders"), Duration.ofMinutes(5));
        String federated = this.partner.mint("spiffe://partner.org/client", List.of("orders"), Duration.ofMinutes(5));
        this.runner.run(context -> {
            SpiffeJwtValidator validator = context.getBean(SpiffeJwtValidator.class);
            assertThat(validator.validate(own).getSpiffeId()).hasToString("spiffe://example.org/client");
            assertThatThrownBy(() -> validator.validate(federated)).isInstanceOf(JwtSvidException.class);
        });
        this.runner.withPropertyValues("spiffe.jwt.resource-server.allowed-ids=*").run(context -> assertThat(
                context.getBean(SpiffeJwtValidator.class).validate(federated).getSpiffeId())
                .hasToString("spiffe://partner.org/client"));
    }

    /** The test identity, with a federated trust domain's JWT bundle beside its own. */
    private record Federated(TestIdentitySource delegate, JwtMinter partner) implements SpiffeIdentitySource {

        @Override
        public X509Snapshot snapshot() {
            return this.delegate.snapshot();
        }

        @Override
        public JwtSvid fetchJwtSvid(String audience, String... extraAudiences) {
            return this.delegate.fetchJwtSvid(audience, extraAudiences);
        }

        @Override
        public Optional<JwtBundleSet> jwtBundles() {
            return Optional.of(JwtBundleSet.of(List.of(this.delegate.minter().bundle(), this.partner.bundle())));
        }

        @Override
        public void addListener(SpiffeIdentityListener listener) {
            this.delegate.addListener(listener);
        }

        @Override
        public String sourceType() {
            return "federated test";
        }

        @Override
        public void close() {
            this.delegate.close();
        }
    }
}
