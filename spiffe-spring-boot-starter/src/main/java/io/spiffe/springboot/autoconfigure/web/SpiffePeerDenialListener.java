package io.spiffe.springboot.autoconfigure.web;

/**
 * Told about each request the peer filter refuses, or would refuse in audit mode, for metrics, audit logs or alerts.
 * <p>
 * Every bean of this type is called by the auto-configured {@link SpiffePeerAuthorizationFilter} and
 * {@link SpiffePeerWebFilter}, on the request thread, before the response is written. Keep it quick and do not throw:
 * a {@link RuntimeException} is logged and ignored, and the request is refused either way.
 *
 * @author bnasslahsen
 */
@FunctionalInterface
public interface SpiffePeerDenialListener {

    /**
     * Called once per refused request.
     *
     * @param denial what was refused and why
     */
    void onDenied(SpiffePeerDenial denial);
}
