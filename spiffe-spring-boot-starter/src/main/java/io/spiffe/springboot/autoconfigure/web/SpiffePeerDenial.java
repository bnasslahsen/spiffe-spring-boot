package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;

/**
 * A request the peer filter refused, or would have refused in audit mode.
 *
 * @param status   the HTTP status answered, or that audit mode would have answered: 401 when the caller presented no
 *                 X.509-SVID, 403 when its SPIFFE ID is not on the allow-list
 * @param peer     the caller's SPIFFE ID, or {@code null} when it presented none
 * @param method   the HTTP method
 * @param path     the request path
 * @param enforced {@code true} if the request was refused, {@code false} if audit mode
 *                 ({@code spiffe.mtls.server.mode=audit}) let it through
 * @param reason   why the policy refused the request, as given by its
 *                 {@link SpiffeAuthorizationPolicy.Decision#reason() decision}
 * @author bnasslahsen
 */
public record SpiffePeerDenial(int status, SpiffeId peer, String method, String path, boolean enforced, String reason) {
}
