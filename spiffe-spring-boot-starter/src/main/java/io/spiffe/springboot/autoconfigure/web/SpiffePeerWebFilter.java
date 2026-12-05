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
import java.util.Optional;

/**
 * Reactive twin of SpiffePeerAuthorizationFilter.
 * <p>
 * The SPIFFE ID is read from the leaf of the peer certificate chain in the request's {@link SslInfo}, and stored under
 * {@link SpiffePeers#ATTRIBUTE} in the exchange attributes. The chain itself is not verified here; that is the job of
 * the TLS layer. Then:
 * <ul>
 * <li>if the allow-list matches any SPIFFE ID (no allowed IDs configured), or the path within the application matches
 * one of the exclude paths (Ant-style patterns), the exchange proceeds. As in the servlet filter, exclusion only
 * applies to a raw path that is already canonical;</li>
 * <li>if the caller presented no X.509-SVID (no TLS, no client certificate, or a leaf without exactly one valid
 * {@code spiffe://} URI SAN), the response is completed with HTTP 401 Unauthorized and an empty body;</li>
 * <li>if the caller's SPIFFE ID does not match the allow-list, the response is completed with HTTP 403 Forbidden and
 * an empty body;</li>
 * <li>otherwise the exchange proceeds.</li>
 * </ul>
 *
 * @see SpiffePeerAuthorizationFilter
 * @author bnasslahsen
 */
public class SpiffePeerWebFilter implements WebFilter {

    private final SpiffeIdMatcher allowed;

    private final List<String> excludePaths;

    /**
     * Creates a filter that enforces the given allow-list outside the given exclude paths.
     *
     * @param allowed      the SPIFFE IDs allowed to call; {@link SpiffeIdMatcher#any()} records the peer without
     *                     enforcing anything
     * @param excludePaths Ant-style path patterns, relative to the application context path, that skip enforcement
     * @throws NullPointerException if {@code excludePaths} or one of its elements is {@code null}
     */
    public SpiffePeerWebFilter(SpiffeIdMatcher allowed, List<String> excludePaths) {
        this.allowed = allowed;
        this.excludePaths = List.copyOf(excludePaths);
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        SslInfo ssl = exchange.getRequest().getSslInfo();
        Optional<SpiffeId> peer = ssl != null ? SpiffePeers.fromChain(ssl.getPeerCertificates()) : Optional.empty();
        peer.ifPresent(id -> exchange.getAttributes().put(SpiffePeers.ATTRIBUTE, id));
        String path = exchange.getRequest().getPath().pathWithinApplication().value();
        if (this.allowed.isAny() || SpiffePeers.isExcluded(path, this.excludePaths)) {
            return chain.filter(exchange);
        }
        if (peer.isEmpty()) {
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }
        if (!this.allowed.matches(peer.get())) {
            exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
            return exchange.getResponse().setComplete();
        }
        return chain.filter(exchange);
    }
}
