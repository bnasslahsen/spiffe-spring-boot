package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;

import java.util.Objects;

/**
 * Decides whether an mTLS caller may make a request. The peer authorization filters ask it for every request that is
 * not on an excluded path.
 * <p>
 * The starter's policy is built from {@code spiffe.mtls.server.allowed-ids} and {@code spiffe.mtls.server.rules}; see
 * {@link SpiffeRuleAuthorizationPolicy}. An application replaces it by defining a bean of this type, for example to
 * ask a policy engine or to read rules from a database:
 *
 * <pre>{@code
 * @Bean
 * SpiffeAuthorizationPolicy policy(Entitlements entitlements) {
 *     return request -> request.hasPeer() && entitlements.allows(request.peer(), request.method(), request.path())
 *             ? Decision.allow() : Decision.deny("not entitled");
 * }
 * }</pre>
 *
 * A denied request is answered with 401 when the caller presented no X.509-SVID, and with 403 otherwise. The policy is
 * called on the request thread, of a servlet container or of an event loop, so it must not block for long; a policy
 * that calls a remote service should cache its answers.
 *
 * @author bnasslahsen
 */
@FunctionalInterface
public interface SpiffeAuthorizationPolicy {

    /**
     * Decides on a request.
     *
     * @param request the caller and what it asks for
     * @return the decision, never {@code null}
     */
    Decision authorize(Request request);

    /**
     * Returns the policy of a single allow-list: any request when the list accepts any SPIFFE ID, and otherwise only
     * callers that present an X.509-SVID with a SPIFFE ID on the list.
     *
     * @param allowed the SPIFFE IDs allowed to call
     * @return the policy
     */
    static SpiffeAuthorizationPolicy allowing(SpiffeIdMatcher allowed) {
        Objects.requireNonNull(allowed, "allowed");
        return request -> allowed.isAny() ? Decision.allow() : Decision.of(request, allowed);
    }

    /**
     * The caller and what it asks for.
     *
     * @param peer   the caller's SPIFFE ID, from a certificate chain the TLS layer has verified, or {@code null} when
     *               the caller presented no X.509-SVID
     * @param method the HTTP method, in upper case
     * @param path   the request path within the application, as the caller sent it: not decoded and not normalised.
     *               A policy that matches on it must treat {@code %2e}, {@code ;} and the like with the same care as
     *               the framework that dispatches the request
     */
    record Request(SpiffeId peer, String method, String path) {

        /**
         * Creates a request.
         */
        public Request {
            Objects.requireNonNull(method, "method");
            Objects.requireNonNull(path, "path");
        }

        /**
         * Returns whether the caller presented an X.509-SVID.
         *
         * @return {@code true} if {@link #peer()} is not {@code null}
         */
        public boolean hasPeer() {
            return this.peer != null;
        }
    }

    /**
     * A decision, with the reason of a refusal for the response and the logs.
     *
     * @param allowed whether the request may proceed
     * @param reason  why it may not; {@code null} when allowed
     */
    record Decision(boolean allowed, String reason) {

        private static final Decision ALLOW = new Decision(true, null);

        /**
         * Lets the request proceed.
         *
         * @return the decision
         */
        public static Decision allow() {
            return ALLOW;
        }

        /**
         * Refuses the request.
         *
         * @param reason why, in a few words; sent to the caller as the error message, so it must not reveal a secret
         * @return the decision
         */
        public static Decision deny(String reason) {
            return new Decision(false, Objects.requireNonNull(reason, "reason"));
        }

        /**
         * Allows a caller that presents an X.509-SVID with one of the given SPIFFE IDs, and refuses any other.
         *
         * @param request the request
         * @param allowed the SPIFFE IDs allowed to make it
         * @return the decision
         */
        public static Decision of(Request request, SpiffeIdMatcher allowed) {
            if (!request.hasPeer()) {
                return deny("a SPIFFE X.509-SVID client certificate is required");
            }
            return allowed.matches(request.peer()) ? ALLOW : deny("SPIFFE ID " + request.peer() + " is not allowed");
        }
    }
}
