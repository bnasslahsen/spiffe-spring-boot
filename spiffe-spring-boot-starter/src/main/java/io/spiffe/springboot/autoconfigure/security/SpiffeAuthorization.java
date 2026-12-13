package io.spiffe.springboot.autoconfigure.security;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.springframework.security.core.Authentication;

/**
 * SPIFFE ID checks for method security, registered as the bean {@code spiffeAuthz}.
 *
 * <pre>{@code
 * @PreAuthorize("@spiffeAuthz.hasId(authentication, 'spiffe://example.org/ns/ops/*')")
 * void purge() { ... }
 * }</pre>
 *
 * The caller's SPIFFE ID is {@link Authentication#getName()}, which holds for X.509-SVID authentication configured
 * with {@link SpiffeHttpConfigurer} and for JWT-SVID authentication. The checks fail closed, like
 * {@link SpiffeAuthorizationManagers}: an unauthenticated caller, or one whose name is not a SPIFFE ID (a user, for
 * instance), is refused.
 *
 * @author bnasslahsen
 */
public class SpiffeAuthorization {

    /** The name under which the bean is registered. */
    public static final String BEAN_NAME = "spiffeAuthz";

    // Patterns come from annotations, so the set of keys is small and fixed.
    private final Map<List<String>, SpiffeIdMatcher> matchers = new ConcurrentHashMap<>();

    /**
     * Returns whether the caller's SPIFFE ID matches one of the patterns (exact, {@code prefix/*}, or trust domain).
     *
     * @param authentication the current authentication, {@code authentication} in an expression
     * @param patterns       the SPIFFE ID patterns to accept; at least one
     * @return {@code true} if the caller is an authenticated workload whose SPIFFE ID matches
     * @throws IllegalArgumentException if no pattern is given or one is not a valid pattern
     */
    public boolean hasId(Authentication authentication, String... patterns) {
        if (patterns.length == 0) {
            throw new IllegalArgumentException("hasId requires at least one SPIFFE ID pattern");
        }
        SpiffeIdMatcher matcher = this.matchers.computeIfAbsent(List.of(patterns), SpiffeIdMatcher::of);
        return SpiffeAuthorizationManagers.matches(authentication, matcher);
    }

    /**
     * Returns whether the caller's SPIFFE ID belongs to the trust domain.
     *
     * @param authentication the current authentication
     * @param trustDomain    the trust domain, with or without {@code spiffe://}
     * @return {@code true} if the caller is an authenticated workload of that trust domain
     */
    public boolean inTrustDomain(Authentication authentication, String trustDomain) {
        return hasId(authentication, trustDomain.startsWith("spiffe://") ? trustDomain : "spiffe://" + trustDomain);
    }

    /**
     * Returns whether the caller is an authenticated workload, whatever its SPIFFE ID.
     *
     * @param authentication the current authentication
     * @return {@code true} if the caller's name is a SPIFFE ID
     */
    public boolean isWorkload(Authentication authentication) {
        return SpiffeAuthorizationManagers.matches(authentication, SpiffeIdMatcher.any());
    }
}
