package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.springboot.jwt.internal.SpiffeJwtSvid;
import io.spiffe.springboot.security.SpiffeAuthorization;
import io.spiffe.springboot.security.SpiffeAuthorizationManagers;
import io.spiffe.springboot.security.SpiffeIdX509PrincipalExtractor;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

import java.security.cert.X509Certificate;
import java.time.Instant;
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
    @DisplayName("hasSpiffeId and inTrustDomain authorize on the SPIFFE ID the client certificate proves")
    void authorizationManagers() {
        AuthorizationManager<Object> exact = SpiffeAuthorizationManagers.hasSpiffeId("spiffe://example.org/a");
        AuthorizationManager<Object> domain = SpiffeAuthorizationManagers.inTrustDomain("example.org");
        Authentication alice = x509("spiffe://example.org/a", "spiffe://example.org/a");
        Authentication other = x509("spiffe://other.org/a", "spiffe://other.org/a");
        assertThat(exact.authorize(() -> alice, new Object()).isGranted()).isTrue();
        assertThat(domain.authorize(() -> alice, new Object()).isGranted()).isTrue();
        assertThat(domain.authorize(() -> other, new Object()).isGranted()).isFalse();
    }

    @Test
    @DisplayName("a login named like a SPIFFE ID is denied unless a certificate or a JWT-SVID proves that ID")
    void nameAloneIsNotEnough() {
        AuthorizationManager<Object> exact = SpiffeAuthorizationManagers.hasSpiffeId("spiffe://example.org/a");
        var username = new TestingAuthenticationToken("spiffe://example.org/a", "password", List.of());
        username.setAuthenticated(true);
        Authentication otherCertificate = x509("spiffe://example.org/a", "spiffe://example.org/b");
        Jwt idpToken = jwt("spiffe://example.org/a");
        Authentication foreignJwt = new JwtAuthenticationToken(idpToken, List.of(), "spiffe://example.org/a");
        Authentication jwtSvid = new JwtAuthenticationToken(new SpiffeJwtSvid(idpToken), List.of(),
                "spiffe://example.org/a");
        assertThat(exact.authorize(() -> username, new Object()).isGranted()).isFalse();
        assertThat(exact.authorize(() -> otherCertificate, new Object()).isGranted()).isFalse();
        assertThat(exact.authorize(() -> foreignJwt, new Object()).isGranted()).isFalse();
        assertThat(exact.authorize(() -> jwtSvid, new Object()).isGranted()).isTrue();
    }

    private Authentication x509(String name, String certificateId) {
        return new PreAuthenticatedAuthenticationToken(name, this.pki.issue(certificateId).leaf(), List.of());
    }

    private static Jwt jwt(String subject) {
        Instant now = Instant.now();
        return Jwt.withTokenValue("token").header("alg", "ES256").subject(subject).issuedAt(now)
                .expiresAt(now.plusSeconds(300)).build();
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

    @Test
    @DisplayName("spiffeAuthz checks the proven SPIFFE ID and refuses users, names alone, anonymous callers and empty patterns")
    void spiffeAuthz() {
        SpiffeAuthorization authz = new SpiffeAuthorization();
        Authentication bob = x509("spiffe://example.org/ns/demo/sa/bob", "spiffe://example.org/ns/demo/sa/bob");
        var nameOnly = new TestingAuthenticationToken("spiffe://example.org/ns/demo/sa/bob", null, List.of());
        nameOnly.setAuthenticated(true);
        var user = new TestingAuthenticationToken("alice", null, List.of());
        user.setAuthenticated(true);
        var unauthenticated = new TestingAuthenticationToken("spiffe://example.org/ns/demo/sa/bob", null);

        assertThat(authz.hasId(bob, "spiffe://example.org/ns/demo/*")).isTrue();
        assertThat(authz.hasId(bob, "spiffe://example.org/ns/ops/*", "spiffe://example.org/ns/demo/sa/bob")).isTrue();
        assertThat(authz.hasId(bob, "spiffe://example.org/ns/ops/*")).isFalse();
        assertThat(authz.inTrustDomain(bob, "example.org")).isTrue();
        assertThat(authz.inTrustDomain(bob, "other.org")).isFalse();
        assertThat(authz.isWorkload(bob)).isTrue();
        assertThat(authz.isWorkload(user)).isFalse();
        assertThat(authz.isWorkload(nameOnly)).isFalse();
        assertThat(authz.hasId(nameOnly, "spiffe://example.org")).isFalse();
        assertThat(authz.hasId(user, "spiffe://example.org")).isFalse();
        assertThat(authz.hasId(unauthenticated, "spiffe://example.org")).isFalse();
        assertThat(authz.hasId(null, "spiffe://example.org")).isFalse();
        assertThatThrownBy(() -> authz.hasId(bob)).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("at least one");
    }

    @Test
    @DisplayName("the spiffeAuthz bean is registered under that name and backs off to the application's")
    void spiffeAuthzBean() {
        ApplicationContextRunner runner = new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SpiffeSecurityAutoConfiguration.class));
        runner.run(context -> assertThat(context.getBean("spiffeAuthz")).isExactlyInstanceOf(SpiffeAuthorization.class));
        runner.withBean("spiffeAuthz", String.class, () -> "mine")
                .run(context -> assertThat(context).doesNotHaveBean(SpiffeAuthorization.class));
    }
}
