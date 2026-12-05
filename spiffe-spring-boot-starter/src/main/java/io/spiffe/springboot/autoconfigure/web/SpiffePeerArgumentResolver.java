package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import org.springframework.core.MethodParameter;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;
import org.springframework.web.server.ResponseStatusException;

/**
 * Resolves {@code @SpiffePeer} parameters on Spring MVC controllers.
 * <p>
 * Reads the caller's {@link SpiffeId} from the {@link SpiffePeers#ATTRIBUTE} request attribute, which
 * {@link SpiffePeerAuthorizationFilter} sets. When the attribute is absent and {@link SpiffePeer#required()} is
 * {@code true}, a {@link ResponseStatusException} with HTTP 401 Unauthorized is thrown; when it is {@code false},
 * {@code null} is resolved. A {@link String} parameter receives the string form of the SPIFFE ID.
 *
 * @author bnasslahsen
 */
public class SpiffePeerArgumentResolver implements HandlerMethodArgumentResolver {

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return parameter.hasParameterAnnotation(SpiffePeer.class);
    }

    @Override
    public Object resolveArgument(MethodParameter parameter, ModelAndViewContainer mavContainer,
            NativeWebRequest webRequest, WebDataBinderFactory binderFactory) {
        SpiffeId id = (SpiffeId) webRequest.getAttribute(SpiffePeers.ATTRIBUTE, RequestAttributes.SCOPE_REQUEST);
        if (id == null && parameter.getParameterAnnotation(SpiffePeer.class).required()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "no SPIFFE X.509-SVID client certificate");
        }
        return SpiffePeers.convert(id, parameter.getParameterType());
    }
}
