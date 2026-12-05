package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

/**
 * Records the mTLS caller's SPIFFE ID on the request and, when an allow-list is set, refuses everyone else with 403.
 * <p>
 * The SPIFFE ID is read from the leaf of the client certificate chain found in the
 * {@code jakarta.servlet.request.X509Certificate} request attribute, and stored under {@link SpiffePeers#ATTRIBUTE}.
 * The chain itself is not verified here; that is the job of the TLS layer. Then:
 * <ul>
 * <li>if the allow-list matches any SPIFFE ID (no allowed IDs configured), or the request path, relative to the
 * context path, matches one of the exclude paths (Ant-style patterns), the request proceeds. Exclusion only applies
 * to a raw path that is already canonical (no {@code .}/{@code ..} segments, {@code ;} parameters, {@code %} escapes,
 * empty segments or backslashes), so a path the container would normalise elsewhere, such as
 * {@code /actuator/..;/admin}, is enforced;</li>
 * <li>if the caller presented no X.509-SVID (no client certificate, or a leaf without exactly one valid
 * {@code spiffe://} URI SAN), the response is an HTTP 401 Unauthorized error;</li>
 * <li>if the caller's SPIFFE ID does not match the allow-list, the response is an HTTP 403 Forbidden error;</li>
 * <li>otherwise the request proceeds.</li>
 * </ul>
 *
 * @author bnasslahsen
 */
public class SpiffePeerAuthorizationFilter extends OncePerRequestFilter {

    private static final String CERTIFICATE_ATTRIBUTE = "jakarta.servlet.request.X509Certificate";

    private final SpiffeIdMatcher allowed;

    private final List<String> excludePaths;

    /**
     * Creates a filter that enforces the given allow-list outside the given exclude paths.
     *
     * @param allowed      the SPIFFE IDs allowed to call; {@link SpiffeIdMatcher#any()} records the peer without
     *                     enforcing anything
     * @param excludePaths Ant-style path patterns, relative to the context path, that skip enforcement
     * @throws NullPointerException if {@code excludePaths} or one of its elements is {@code null}
     */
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
        return SpiffePeers.isExcluded(path, this.excludePaths);
    }
}
