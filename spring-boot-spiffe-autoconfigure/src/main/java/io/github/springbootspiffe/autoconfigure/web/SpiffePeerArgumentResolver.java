package io.github.springbootspiffe.autoconfigure.web;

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
