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
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Records the mTLS caller's SPIFFE ID on the request and asks the {@link SpiffeAuthorizationPolicy} whether the
 * request may proceed.
 * <p>
 * The SPIFFE ID is read from the leaf of the client certificate chain found in the
 * {@code jakarta.servlet.request.X509Certificate} request attribute, and stored under {@link SpiffePeers#ATTRIBUTE}.
 * The chain itself is not verified here; that is the job of the TLS layer. Then:
 * <ul>
 * <li>if the request path, relative to the context path, matches one of the exclude paths (Ant-style patterns), the
 * request proceeds and the policy is not asked. Exclusion only applies
 * to a raw path that is already canonical (no {@code .}/{@code ..} segments, {@code ;} parameters, {@code %} escapes,
 * empty segments or backslashes), so a path the container would normalise elsewhere, such as
 * {@code /actuator/..;/admin}, is enforced;</li>
 * <li>if the policy allows the request, it proceeds. With the starter's policy and neither an allow-list nor a rule
 * configured, that is every request;</li>
 * <li>if the policy refuses it and the caller presented no X.509-SVID (no client certificate, or a leaf without
 * exactly one valid {@code spiffe://} URI SAN), the response is an HTTP 401 Unauthorized error;</li>
 * <li>if the policy refuses a caller that has a SPIFFE ID, the response is an HTTP 403 Forbidden error.</li>
 * </ul>
 * In audit-only mode nothing is refused: a request that would get a 401 or a 403 is logged at WARN with its method,
 * path and reason, at most once a minute per caller, then proceeds. {@link SpiffePeerDenialListener}s hear of every
 * refusal, enforced or audited.
 *
 * @author bnasslahsen
 */
public class SpiffePeerAuthorizationFilter extends OncePerRequestFilter {

    private static final String CERTIFICATE_ATTRIBUTE = "jakarta.servlet.request.X509Certificate";

    private final SpiffeAuthorizationPolicy policy;

    private final List<String> excludePaths;

    private final SpiffeAuditLog audit;

    private final AtomicReference<List<SpiffePeerDenialListener>> denialListeners = new AtomicReference<>(List.of());

    /**
     * Creates a filter that enforces the given allow-list outside the given exclude paths.
     *
     * @param allowed      the SPIFFE IDs allowed to call; {@link SpiffeIdMatcher#any()} records the peer without
     *                     enforcing anything
     * @param excludePaths Ant-style path patterns, relative to the context path, that skip enforcement
     * @throws NullPointerException if {@code excludePaths} or one of its elements is {@code null}
     */
    public SpiffePeerAuthorizationFilter(SpiffeIdMatcher allowed, List<String> excludePaths) {
        this(SpiffeAuthorizationPolicy.allowing(allowed), excludePaths);
    }

    /**
     * Creates a filter that enforces the given allow-list, or only audits it, outside the given exclude paths.
     *
     * @param allowed      the SPIFFE IDs allowed to call; {@link SpiffeIdMatcher#any()} records the peer without
     *                     enforcing anything
     * @param excludePaths Ant-style path patterns, relative to the context path, that skip enforcement
     * @param auditOnly    {@code true} to let through each request the allow-list would refuse, and log it at WARN at most
     *                     once a minute per caller
     * @throws NullPointerException if {@code excludePaths} or one of its elements is {@code null}
     */
    public SpiffePeerAuthorizationFilter(SpiffeIdMatcher allowed, List<String> excludePaths, boolean auditOnly) {
        this(SpiffeAuthorizationPolicy.allowing(allowed), excludePaths, auditOnly);
    }

    /**
     * Creates a filter that enforces the given policy outside the given exclude paths.
     *
     * @param policy       decides on every request that is not excluded
     * @param excludePaths Ant-style path patterns, relative to the context path, that skip enforcement
     * @throws NullPointerException if an argument or an element of {@code excludePaths} is {@code null}
     */
    public SpiffePeerAuthorizationFilter(SpiffeAuthorizationPolicy policy, List<String> excludePaths) {
        this(policy, excludePaths, false);
    }

    /**
     * Creates a filter that enforces the given policy, or only audits it, outside the given exclude paths.
     *
     * @param policy       decides on every request that is not excluded
     * @param excludePaths Ant-style path patterns, relative to the context path, that skip enforcement
     * @param auditOnly    {@code true} to let through each request the policy refuses, and log it at WARN at most once a
     *                     minute per caller
     * @throws NullPointerException if an argument or an element of {@code excludePaths} is {@code null}
     */
    public SpiffePeerAuthorizationFilter(SpiffeAuthorizationPolicy policy, List<String> excludePaths, boolean auditOnly) {
        this.policy = Objects.requireNonNull(policy, "policy");
        this.excludePaths = List.copyOf(excludePaths);
        this.audit = auditOnly ? new SpiffeAuditLog() : null;
    }

    /**
     * Sets who is told about each refused request. The auto-configuration passes every
     * {@link SpiffePeerDenialListener} bean.
     *
     * @param denialListeners the listeners, called in order
     */
    public void setDenialListeners(List<SpiffePeerDenialListener> denialListeners) {
        this.denialListeners.set(List.copyOf(denialListeners));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Optional<SpiffeId> peer = SpiffePeers.fromChain(request.getAttribute(CERTIFICATE_ATTRIBUTE));
        peer.ifPresent(id -> request.setAttribute(SpiffePeers.ATTRIBUTE, id));
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (SpiffePeers.isExcluded(path, this.excludePaths)) {
            chain.doFilter(request, response);
            return;
        }
        SpiffeAuthorizationPolicy.Decision decision = this.policy
                .authorize(new SpiffeAuthorizationPolicy.Request(peer.orElse(null), request.getMethod(), path));
        // A policy that answers nothing has not allowed the request.
        if (decision != null && decision.allowed()) {
            chain.doFilter(request, response);
            return;
        }
        int status = peer.isEmpty() ? HttpServletResponse.SC_UNAUTHORIZED : HttpServletResponse.SC_FORBIDDEN;
        SpiffePeers.denied(this.denialListeners.get(), status, peer.orElse(null), request.getMethod(),
                request.getRequestURI(), this.audit == null);
        if (this.audit != null) {
            this.audit.refused(request.getMethod(), request.getRequestURI(), peer);
            chain.doFilter(request, response);
            return;
        }
        response.sendError(status,
                (decision != null && decision.reason() != null) ? decision.reason() : "the request is not allowed");
    }
}
