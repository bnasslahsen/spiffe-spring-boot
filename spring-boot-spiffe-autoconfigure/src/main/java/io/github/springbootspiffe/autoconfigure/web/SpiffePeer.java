package io.github.springbootspiffe.autoconfigure.web;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Injects the mTLS caller's SPIFFE ID (an io.spiffe.spiffeid.SpiffeId or String) into a controller method parameter.
 *
 * @author bnasslahsen
 */
@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface SpiffePeer {

	/** Fail with 401 when the caller presented no SVID; otherwise the parameter is null. */
	boolean required() default true;
}
