package io.github.springbootspiffe.autoconfigure.web;

import java.util.List;
import java.util.Optional;

import io.github.springbootspiffe.core.tls.SpiffeIdMatcher;
import io.spiffe.spiffeid.SpiffeId;
import reactor.core.publisher.Mono;

import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.SslInfo;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

/**
 * Reactive twin of SpiffePeerAuthorizationFilter.
 *
 * @author bnasslahsen
 */
public class SpiffePeerWebFilter implements WebFilter {

	private final SpiffeIdMatcher allowed;

	private final List<String> excludePaths;

	private final AntPathMatcher paths = new AntPathMatcher();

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
		if (this.allowed.isAny() || this.excludePaths.stream().anyMatch(p -> this.paths.match(p, path))) {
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
