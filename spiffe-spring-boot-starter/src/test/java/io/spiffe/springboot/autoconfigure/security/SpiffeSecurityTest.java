package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

import java.security.cert.X509Certificate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for the SPIFFE ID extractor, authorization managers and security auto-configuration.
 *
 * @author bnasslahsen
 */
class SpiffeSecurityTest {

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    @Test
    @DisplayName("the principal is the SPIFFE ID; a non-SVID certificate is bad credentials")
    void extractor() {
        SpiffeIdX509PrincipalExtractor extractor = new SpiffeIdX509PrincipalExtractor();
        assertThat(extractor.extractPrincipal(this.pki.issue("spiffe://example.org/a").leaf()))
                .isEqualTo("spiffe://example.org/a");
        X509Certificate notAnSvid = this.pki.issueWithoutUriSan().leaf();
        assertThatThrownBy(() -> extractor.extractPrincipal(notAnSvid))
                .isInstanceOf(BadCredentialsException.class);
    }

    @Test
    @DisplayName("hasSpiffeId and inTrustDomain authorize on the authenticated name")
    void authorizationManagers() {
        AuthorizationManager<Object> exact = SpiffeAuthorizationManagers.hasSpiffeId("spiffe://example.org/a");
        AuthorizationManager<Object> domain = SpiffeAuthorizationManagers.inTrustDomain("example.org");
        var alice = new TestingAuthenticationToken("spiffe://example.org/a", null, List.of());
        alice.setAuthenticated(true);
        var other = new TestingAuthenticationToken("spiffe://other.org/a", null, List.of());
        other.setAuthenticated(true);
        var notSpiffe = new TestingAuthenticationToken("bob", null, List.of());
        notSpiffe.setAuthenticated(true);
        assertThat(exact.authorize(() -> alice, new Object()).isGranted()).isTrue();
        assertThat(domain.authorize(() -> alice, new Object()).isGranted()).isTrue();
        assertThat(domain.authorize(() -> other, new Object()).isGranted()).isFalse();
        assertThat(exact.authorize(() -> notSpiffe, new Object()).isGranted()).isFalse();
    }

    @Test
    @DisplayName("hasSpiffeId with no pattern is refused instead of granting every SPIFFE ID")
    void emptyPatternsAreRefused() {
        assertThatThrownBy(SpiffeAuthorizationManagers::hasSpiffeId).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("at least one");
    }

    @Test
    @DisplayName("the extractor bean appears with Spring Security and disappears without it")
    void autoConfiguration() {
        ApplicationContextRunner runner = new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SpiffeSecurityAutoConfiguration.class));
        runner.run(context -> assertThat(context).hasSingleBean(SpiffeIdX509PrincipalExtractor.class));
        runner.withClassLoader(new FilteredClassLoader(X509PrincipalExtractor.class))
                .run(context -> assertThat(context).doesNotHaveBean(SpiffeIdX509PrincipalExtractor.class));
    }
}
