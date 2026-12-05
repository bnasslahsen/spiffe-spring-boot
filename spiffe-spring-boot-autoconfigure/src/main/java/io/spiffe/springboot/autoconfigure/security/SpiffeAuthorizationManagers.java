package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;

import java.util.List;
import java.util.function.Supplier;

/**
 * Authorization rules on the caller's SPIFFE ID, which is the principal name for both x509 and JWT-SVID authentication.
 * <p>
 * The managers returned by this class parse {@link Authentication#getName()} as a {@link SpiffeId} and match it
 * against a {@link SpiffeIdMatcher}. They fail closed: access is denied when there is no {@link Authentication}, when
 * it is not authenticated, when its name is {@code null}, or when its name is not a valid SPIFFE ID.
 * <p>
 * Example: {@code .requestMatchers("/orders/**").access(hasSpiffeId("spiffe://example.org/billing"))}.
 *
 * @author bnasslahsen
 */
public final class SpiffeAuthorizationManagers {

    private SpiffeAuthorizationManagers() {
    }

    /**
     * Grants when the authenticated SPIFFE ID matches one of the patterns (exact, prefix/*, or trust domain).
     * <p>
     * Each pattern is either an exact SPIFFE ID ({@code spiffe://example.org/service}), a path prefix ending in
     * {@code /*} ({@code spiffe://example.org/ns/prod/*}), or a whole trust domain ({@code spiffe://example.org}).
     * The patterns are validated eagerly, when this method is called, and at least one is required: an empty list is
     * refused rather than read as "accept any SPIFFE ID". Callers that cannot be matched (see the class description) are
     * denied.
     *
     * @param <T>      the type of the secured object
     * @param patterns the SPIFFE ID patterns to accept
     * @return an {@link AuthorizationManager} that grants access only to callers whose SPIFFE ID matches a pattern
     * @throws IllegalArgumentException if no pattern is given, or a pattern does not start with {@code spiffe://}
     * @throws io.spiffe.exception.InvalidSpiffeIdException if a pattern is not a valid SPIFFE ID or trust domain
     * @throws NullPointerException     if {@code patterns} or one of its elements is {@code null}
     */
    public static <T> AuthorizationManager<T> hasSpiffeId(String... patterns) {
        if (patterns.length == 0) {
            // SpiffeIdMatcher reads an empty list as "any SPIFFE ID", which must never be what an explicit rule means.
            throw new IllegalArgumentException("hasSpiffeId requires at least one SPIFFE ID pattern");
        }
        SpiffeIdMatcher matcher = SpiffeIdMatcher.of(List.of(patterns));
        return new AuthorizationManager<>() {
            @Override
            public AuthorizationResult authorize(Supplier<? extends Authentication> authentication, T object) {
                return new AuthorizationDecision(matches(authentication.get(), matcher));
            }
        };
    }

    /**
     * Grants any caller whose SPIFFE ID belongs to the given trust domain.
     * <p>
     * The {@code spiffe://} scheme is prepended when missing, then the result is passed to {@link #hasSpiffeId}. A
     * value that carries a path (e.g. {@code example.org/service}) is therefore treated as an exact SPIFFE ID rather
     * than a trust domain.
     *
     * @param <T>         the type of the secured object
     * @param trustDomain the trust domain name, with or without the {@code spiffe://} scheme (e.g. {@code example.org})
     * @return an {@link AuthorizationManager} that grants access only to callers in the given trust domain
     * @throws IllegalArgumentException if the resulting pattern is not valid
     * @throws io.spiffe.exception.InvalidSpiffeIdException if the trust domain name is not valid
     * @throws NullPointerException     if {@code trustDomain} is {@code null}
     */
    public static <T> AuthorizationManager<T> inTrustDomain(String trustDomain) {
        return hasSpiffeId(trustDomain.startsWith("spiffe://") ? trustDomain : "spiffe://" + trustDomain);
    }

    static boolean matches(Authentication authentication, SpiffeIdMatcher matcher) {
        if (authentication == null || !authentication.isAuthenticated() || authentication.getName() == null) {
            return false;
        }
        try {
            return matcher.matches(SpiffeId.parse(authentication.getName()));
        } catch (RuntimeException ex) {
            return false;
        }
    }
}
