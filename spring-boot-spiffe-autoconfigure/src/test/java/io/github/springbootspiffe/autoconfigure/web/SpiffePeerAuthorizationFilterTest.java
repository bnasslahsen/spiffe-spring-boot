package io.github.springbootspiffe.autoconfigure.web;

import java.security.cert.X509Certificate;
import java.util.List;

import io.github.springbootspiffe.core.tls.SpiffeIdMatcher;
import io.github.springbootspiffe.test.TestPki;
import io.spiffe.spiffeid.SpiffeId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffePeerAuthorizationFilter} in open and enforced modes.
 *
 * @author bnasslahsen
 */
class SpiffePeerAuthorizationFilterTest {

	private final TestPki pki = TestPki.forTrustDomain("example.org");

	private MockHttpServletResponse run(SpiffeIdMatcher allowed, String path, X509Certificate[] chain) throws Exception {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
		if (chain != null) {
			request.setAttribute("jakarta.servlet.request.X509Certificate", chain);
		}
		MockHttpServletResponse response = new MockHttpServletResponse();
		new SpiffePeerAuthorizationFilter(allowed, List.of("/actuator/**")).doFilter(request, response, new MockFilterChain());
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
}
