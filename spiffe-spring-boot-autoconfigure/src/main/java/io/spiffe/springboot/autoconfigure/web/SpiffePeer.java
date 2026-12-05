package io.spiffe.springboot.autoconfigure.web;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Injects the mTLS caller's SPIFFE ID (an io.spiffe.spiffeid.SpiffeId or String) into a controller method parameter.
 * <p>
 * The value is the one recorded on the request by {@link SpiffePeerAuthorizationFilter} (servlet) or
 * {@link SpiffePeerWebFilter} (reactive) under {@link SpiffePeers#ATTRIBUTE}. A {@link String} parameter receives the
 * string form of the SPIFFE ID; any other parameter type receives the {@link io.spiffe.spiffeid.SpiffeId} itself.
 * <p>
 * Example: {@code public String hello(@SpiffePeer SpiffeId caller)}.
 *
 * @author bnasslahsen
 */
@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface SpiffePeer {

    /**
     * Fail with 401 when the caller presented no SVID; otherwise the parameter is null.
     * <p>
     * When {@code true} (the default) and no SPIFFE ID was recorded for the request, resolution fails with a
     * {@link org.springframework.web.server.ResponseStatusException} carrying HTTP 401 Unauthorized. When
     * {@code false}, the parameter is {@code null} in that case.
     *
     * @return whether a caller SPIFFE ID is required
     */
    boolean required() default true;
}
