package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.springframework.security.core.Authentication;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * SPIFFE ID checks for method security, registered as the bean {@code spiffeAuthz}.
 *
 * <pre>{@code
 * @PreAuthorize("@spiffeAuthz.hasId(authentication, 'spiffe://example.org/ns/ops/*')")
 * void purge() { ... }
 * }</pre>
 *
 * The checks apply the same rule as {@link SpiffeAuthorizationManagers}: the caller's SPIFFE ID is
 * {@link Authentication#getName()}, and it counts only when the credentials prove it, that is an X.509-SVID with that
 * ID (as {@link SpiffeHttpConfigurer} sets up) or a JWT-SVID validated by the starter's decoder. They fail closed: an
 * unauthenticated caller, a user, or a name that only looks like a SPIFFE ID is refused.
 *
 * @author bnasslahsen
 */
public class SpiffeAuthorization {

    /** The name under which the bean is registered. */
    public static final String BEAN_NAME = "spiffeAuthz";

    // Patterns normally come from annotations; the bound keeps an expression that passes request data from growing it.
    private static final int MAX_CACHED_MATCHERS = 256;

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
        List<String> key = List.of(patterns);
        SpiffeIdMatcher matcher = this.matchers.get(key);
        if (matcher == null) {
            matcher = SpiffeIdMatcher.of(key);
            if (this.matchers.size() >= MAX_CACHED_MATCHERS) {
                this.matchers.clear();
            }
            this.matchers.put(key, matcher);
        }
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
     * @return {@code true} if the caller's SPIFFE ID is proven by its credentials
     */
    public boolean isWorkload(Authentication authentication) {
        return SpiffeAuthorizationManagers.matches(authentication, SpiffeIdMatcher.any());
    }
}
