package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.SslInfo;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Reactive twin of SpiffePeerAuthorizationFilter.
 * <p>
 * The SPIFFE ID is read from the leaf of the peer certificate chain in the request's {@link SslInfo}, and stored under
 * {@link SpiffePeers#ATTRIBUTE} in the exchange attributes. The chain itself is not verified here; that is the job of
 * the TLS layer. Then:
 * <ul>
 * <li>if the path within the application matches one of the exclude paths (Ant-style patterns), the exchange proceeds
 * and the {@link SpiffeAuthorizationPolicy} is not asked. As in the servlet filter, exclusion only applies to a raw
 * path that is already canonical;</li>
 * <li>if the policy allows the request, the exchange proceeds;</li>
 * <li>if the policy refuses it and the caller presented no X.509-SVID (no TLS, no client certificate, or a leaf
 * without exactly one valid {@code spiffe://} URI SAN), the response is completed with HTTP 401 Unauthorized and an
 * empty body;</li>
 * <li>if the policy refuses a caller that has a SPIFFE ID, the response is completed with HTTP 403 Forbidden and an
 * empty body.</li>
 * </ul>
 * In audit-only mode nothing is refused: an exchange that would get a 401 or a 403 is logged at WARN, at most once a
 * minute per caller, then proceeds. {@link SpiffePeerDenialListener}s hear of every refusal, enforced or audited.
 *
 * @see SpiffePeerAuthorizationFilter
 * @author bnasslahsen
 */
public class SpiffePeerWebFilter implements WebFilter {

    private final SpiffeAuthorizationPolicy policy;

    private final List<String> excludePaths;

    private final SpiffeAuditLog audit;

    private final AtomicReference<List<SpiffePeerDenialListener>> denialListeners = new AtomicReference<>(List.of());

    /**
     * Creates a filter that enforces the given allow-list outside the given exclude paths.
     *
     * @param allowed      the SPIFFE IDs allowed to call; {@link SpiffeIdMatcher#any()} records the peer without
     *                     enforcing anything
     * @param excludePaths Ant-style path patterns, relative to the application context path, that skip enforcement
     * @throws NullPointerException if {@code excludePaths} or one of its elements is {@code null}
     */
    public SpiffePeerWebFilter(SpiffeIdMatcher allowed, List<String> excludePaths) {
        this(SpiffeAuthorizationPolicy.allowing(allowed), excludePaths);
    }

    /**
     * Creates a filter that enforces the given allow-list, or only audits it, outside the given exclude paths.
     *
     * @param allowed      the SPIFFE IDs allowed to call; {@link SpiffeIdMatcher#any()} records the peer without
     *                     enforcing anything
     * @param excludePaths Ant-style path patterns, relative to the application context path, that skip enforcement
     * @param auditOnly    {@code true} to let through each request the allow-list would refuse, and log it at WARN at most
     *                     once a minute per caller
     * @throws NullPointerException if {@code excludePaths} or one of its elements is {@code null}
     */
    public SpiffePeerWebFilter(SpiffeIdMatcher allowed, List<String> excludePaths, boolean auditOnly) {
        this(SpiffeAuthorizationPolicy.allowing(allowed), excludePaths, auditOnly);
    }

    /**
     * Creates a filter that enforces the given policy outside the given exclude paths.
     *
     * @param policy       decides on every request that is not excluded
     * @param excludePaths Ant-style path patterns, relative to the application path, that skip enforcement
     * @throws NullPointerException if an argument or an element of {@code excludePaths} is {@code null}
     */
    public SpiffePeerWebFilter(SpiffeAuthorizationPolicy policy, List<String> excludePaths) {
        this(policy, excludePaths, false);
    }

    /**
     * Creates a filter that enforces the given policy, or only audits it, outside the given exclude paths.
     *
     * @param policy       decides on every request that is not excluded
     * @param excludePaths Ant-style path patterns, relative to the application path, that skip enforcement
     * @param auditOnly    {@code true} to let through each request the policy refuses, and log it at WARN at most once a
     *                     minute per caller
     * @throws NullPointerException if an argument or an element of {@code excludePaths} is {@code null}
     */
    public SpiffePeerWebFilter(SpiffeAuthorizationPolicy policy, List<String> excludePaths, boolean auditOnly) {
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
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        SslInfo ssl = exchange.getRequest().getSslInfo();
        Optional<SpiffeId> peer = ssl != null ? SpiffePeers.fromChain(ssl.getPeerCertificates()) : Optional.empty();
        peer.ifPresent(id -> exchange.getAttributes().put(SpiffePeers.ATTRIBUTE, id));
        String path = exchange.getRequest().getPath().pathWithinApplication().value();
        if (SpiffePeers.isExcluded(path, this.excludePaths)) {
            return chain.filter(exchange);
        }
        SpiffeAuthorizationPolicy.Decision decision = this.policy.authorize(new SpiffeAuthorizationPolicy.Request(
                peer.orElse(null), exchange.getRequest().getMethod().name(), path));
        // A policy that answers nothing has not allowed the request.
        if (decision != null && decision.allowed()) {
            return chain.filter(exchange);
        }
        HttpStatus status = peer.isEmpty() ? HttpStatus.UNAUTHORIZED : HttpStatus.FORBIDDEN;
        String reason = SpiffePeers.reason(decision);
        // The whole path, context path included, as the servlet filter reports it.
        String fullPath = exchange.getRequest().getPath().value();
        SpiffePeers.denied(this.denialListeners.get(), status.value(), peer.orElse(null),
                exchange.getRequest().getMethod().name(), fullPath, this.audit == null, reason);
        if (this.audit != null) {
            this.audit.refused(exchange.getRequest().getMethod().name(), fullPath, peer, status.value(), reason);
            return chain.filter(exchange);
        }
        exchange.getResponse().setStatusCode(status);
        return exchange.getResponse().setComplete();
    }
}
