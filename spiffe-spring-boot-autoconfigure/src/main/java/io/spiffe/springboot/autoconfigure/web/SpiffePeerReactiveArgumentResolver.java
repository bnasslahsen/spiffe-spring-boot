package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import org.springframework.core.MethodParameter;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.BindingContext;
import org.springframework.web.reactive.result.method.HandlerMethodArgumentResolver;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Resolves {@code @SpiffePeer} parameters on WebFlux controllers.
 * <p>
 * Reads the caller's {@link SpiffeId} from the {@link SpiffePeers#ATTRIBUTE} exchange attribute, which
 * {@link SpiffePeerWebFilter} sets. When the attribute is absent and {@link SpiffePeer#required()} is {@code true},
 * the result is an error signal with a {@link ResponseStatusException} carrying HTTP 401 Unauthorized; when it is
 * {@code false}, the result is empty, so the parameter is {@code null}. A {@link String} parameter receives the string
 * form of the SPIFFE ID.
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
