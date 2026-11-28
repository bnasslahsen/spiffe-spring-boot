package io.github.springbootspiffe.autoconfigure.web;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

import io.github.springbootspiffe.core.tls.SpiffeIdMatcher;
import io.spiffe.spiffeid.SpiffeId;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Records the mTLS caller's SPIFFE ID on the request and, when an allow-list is set, refuses everyone else with 403.
 *
 * @author bnasslahsen
 */
public class SpiffePeerAuthorizationFilter extends OncePerRequestFilter {

	private static final String CERTIFICATE_ATTRIBUTE = "jakarta.servlet.request.X509Certificate";

	private final SpiffeIdMatcher allowed;

	private final List<String> excludePaths;

	private final AntPathMatcher paths = new AntPathMatcher();

	public SpiffePeerAuthorizationFilter(SpiffeIdMatcher allowed, List<String> excludePaths) {
		this.allowed = allowed;
		this.excludePaths = List.copyOf(excludePaths);
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
			throws ServletException, IOException {
		Optional<SpiffeId> peer = SpiffePeers.fromChain(request.getAttribute(CERTIFICATE_ATTRIBUTE));
		peer.ifPresent(id -> request.setAttribute(SpiffePeers.ATTRIBUTE, id));
		if (this.allowed.isAny() || excluded(request)) {
			chain.doFilter(request, response);
			return;
		}
		if (peer.isEmpty()) {
			response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "a SPIFFE X.509-SVID client certificate is required");
			return;
		}
		if (!this.allowed.matches(peer.get())) {
			response.sendError(HttpServletResponse.SC_FORBIDDEN, "SPIFFE ID " + peer.get() + " is not allowed");
			return;
		}
		chain.doFilter(request, response);
	}

	private boolean excluded(HttpServletRequest request) {
		String path = request.getRequestURI().substring(request.getContextPath().length());
		return this.excludePaths.stream().anyMatch(pattern -> this.paths.match(pattern, path));
	}
}
