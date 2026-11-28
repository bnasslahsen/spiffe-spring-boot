package io.github.springbootspiffe.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import reactor.core.publisher.Mono;

import org.springframework.core.MethodParameter;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.BindingContext;
import org.springframework.web.reactive.result.method.HandlerMethodArgumentResolver;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;

/**
 * Resolves {@code @SpiffePeer} parameters on WebFlux controllers.
 *
 * @author bnasslahsen
 */
public class SpiffePeerReactiveArgumentResolver implements HandlerMethodArgumentResolver {

	@Override
	public boolean supportsParameter(MethodParameter parameter) {
		return parameter.hasParameterAnnotation(SpiffePeer.class);
	}

	@Override
	public Mono<Object> resolveArgument(MethodParameter parameter, BindingContext bindingContext,
			ServerWebExchange exchange) {
		SpiffeId id = exchange.getAttribute(SpiffePeers.ATTRIBUTE);
		if (id == null) {
			return parameter.getParameterAnnotation(SpiffePeer.class).required()
					? Mono.error(new ResponseStatusException(HttpStatus.UNAUTHORIZED, "no SPIFFE X.509-SVID client certificate"))
					: Mono.empty();
		}
		return Mono.just(SpiffePeers.convert(id, parameter.getParameterType()));
	}
}
