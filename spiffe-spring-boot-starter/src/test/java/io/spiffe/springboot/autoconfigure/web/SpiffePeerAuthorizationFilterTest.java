package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.security.cert.X509Certificate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffePeerAuthorizationFilter} in open and enforced modes.
 *
 * @author bnasslahsen
 */
@ExtendWith(OutputCaptureExtension.class)
class SpiffePeerAuthorizationFilterTest {

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    private MockHttpServletResponse run(SpiffeIdMatcher allowed, String path, X509Certificate[] chain) throws Exception {
        return run(new SpiffePeerAuthorizationFilter(allowed, List.of("/actuator/**")), path, chain);
    }

    private MockHttpServletResponse run(SpiffePeerAuthorizationFilter filter, String path, X509Certificate[] chain)
            throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
        request.setRequestURI(path);
        if (chain != null) {
            request.setAttribute("jakarta.servlet.request.X509Certificate", chain);
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        if (response.getStatus() == 200 && chain != null) {
            assertThat(request.getAttribute(SpiffePeers.ATTRIBUTE)).isInstanceOf(SpiffeId.class);
        }
        return response;
    }

    @Test
    @DisplayName("no allow-list: records the peer and lets everyone through")
    void open() throws Exception {
        assertThat(run(SpiffeIdMatcher.any(), "/x", this.pki.issue("spiffe://example.org/a").chain()).getStatus())
                .isEqualTo(200);
        assertThat(run(SpiffeIdMatcher.any(), "/x", null).getStatus()).isEqualTo(200);
    }

    @Test
    @DisplayName("allow-list: 200 for listed, 403 for unlisted, 401 for no certificate, excluded paths skip")
    void enforced() throws Exception {
        SpiffeIdMatcher allowed = SpiffeIdMatcher.of("spiffe://example.org/a");
        assertThat(run(allowed, "/x", this.pki.issue("spiffe://example.org/a").chain()).getStatus()).isEqualTo(200);
        assertThat(run(allowed, "/x", this.pki.issue("spiffe://example.org/b").chain()).getStatus()).isEqualTo(403);
        assertThat(run(allowed, "/x", null).getStatus()).isEqualTo(401);
        assertThat(run(allowed, "/actuator/health", null).getStatus()).isEqualTo(200);
    }

    @Test
    @DisplayName("a path the container would normalise out of an excluded prefix is enforced, not excluded")
    void nonCanonicalPathsAreEnforced() throws Exception {
        // Tomcat dispatches /actuator/..;/admin to /admin; matching the raw URI against /actuator/** would skip the check.
        SpiffeIdMatcher allowed = SpiffeIdMatcher.of("spiffe://example.org/a");
        for (String path : List.of("/actuator/..;/admin", "/actuator/../admin", "/actuator/%2e%2e/admin",
                "/actuator/./x", "/actuator//x", "/actuator;jsessionid=1/health", "/actuator/..%2fadmin",
                "/actuator\\..\\admin")) {
            assertThat(run(allowed, path, null).getStatus()).as(path).isEqualTo(401);
        }
        assertThat(run(allowed, "/actuator/..;/admin", this.pki.issue("spiffe://example.org/a").chain()).getStatus())
                .isEqualTo(200);
    }

    @Test
    @DisplayName("audit mode lets through what the allow-list would refuse, and logs each such request")
    void audit(CapturedOutput output) throws Exception {
        SpiffePeerAuthorizationFilter filter = new SpiffePeerAuthorizationFilter(
                SpiffeIdMatcher.of("spiffe://example.org/a"), List.of("/actuator/**"), true);

        assertThat(run(filter, "/orders", this.pki.issue("spiffe://example.org/b").chain()).getStatus()).isEqualTo(200);
        assertThat(output).contains("SPIFFE audit: GET /orders would be refused (403")
                .contains("spiffe://example.org/b is not allowed");

        assertThat(run(filter, "/orders", null).getStatus()).isEqualTo(200);
        assertThat(output).contains("SPIFFE audit: GET /orders would be refused (401");
    }

    @Test
    @DisplayName("audit mode logs nothing for an allowed caller or an excluded path")
    void auditIsQuietWhenAllowed(CapturedOutput output) throws Exception {
        SpiffePeerAuthorizationFilter filter = new SpiffePeerAuthorizationFilter(
                SpiffeIdMatcher.of("spiffe://example.org/a"), List.of("/actuator/**"), true);

        assertThat(run(filter, "/orders", this.pki.issue("spiffe://example.org/a").chain()).getStatus()).isEqualTo(200);
        assertThat(run(filter, "/actuator/health", null).getStatus()).isEqualTo(200);
        assertThat(output).doesNotContain("SPIFFE audit");
    }

    @Test
    @DisplayName("canonical paths are recognised as such")
    void canonicalPaths() {
        assertThat(SpiffePeers.isCanonical("/")).isTrue();
        assertThat(SpiffePeers.isCanonical("/actuator/health/liveness")).isTrue();
        assertThat(SpiffePeers.isCanonical("/files/v1.2/a..b")).isTrue();
        assertThat(SpiffePeers.isCanonical("")).isFalse();
        assertThat(SpiffePeers.isCanonical("actuator")).isFalse();
        assertThat(SpiffePeers.isExcluded("/actuator/..;/admin", List.of("/actuator/**"))).isFalse();
        assertThat(SpiffePeers.isExcluded("/actuator/health", List.of("/actuator/**"))).isTrue();
    }
}
