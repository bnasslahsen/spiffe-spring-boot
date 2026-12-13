package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.autoconfigure.jwt.internal.SpiffeJwtSvid;
import io.spiffe.springboot.core.tls.SpiffeCertificates;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.util.ClassUtils;

import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Authorization rules on the caller's SPIFFE ID, which is the principal name for both x509 and JWT-SVID authentication.
 * <p>
 * The managers returned by this class parse {@link Authentication#getName()} as a {@link SpiffeId} and match it
 * against a {@link SpiffeIdMatcher}, but only when the authentication proves that ID: its credentials are the client
 * certificate carrying that SPIFFE ID (x509 authentication), or a JWT-SVID validated by the starter's
 * {@code SpiffeJwtDecoder}. A login whose name merely looks like a SPIFFE ID, such as a username or an identity
 * provider's token, is denied. They fail closed: access is also denied when there is no {@link Authentication}, when
 * it is not authenticated, or when its name is {@code null} or not a valid SPIFFE ID.
 * <p>
 * Example: {@code .requestMatchers("/orders/**").access(hasSpiffeId("spiffe://example.org/billing"))}.
 *
 * @author bnasslahsen
 */
public final class SpiffeAuthorizationManagers {

    private static final boolean JWT_PRESENT = ClassUtils.isPresent("org.springframework.security.oauth2.jwt.Jwt",
            SpiffeAuthorizationManagers.class.getClassLoader());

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
        return (authentication, object) -> new AuthorizationDecision(matches(authentication.get(), matcher));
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
            SpiffeId id = SpiffeId.parse(authentication.getName());
            return provesId(authentication.getCredentials(), id) && matcher.matches(id);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    // The name alone proves nothing: a username or another issuer's token can be called spiffe://... too.
    private static boolean provesId(Object credentials, SpiffeId id) {
        if (credentials instanceof X509Certificate certificate) {
            return SpiffeCertificates.spiffeId(certificate).filter(id::equals).isPresent();
        }
        return JWT_PRESENT && JwtSvids.provesId(credentials, id);
    }

    /** Only loaded when Spring Security's OAuth2 JOSE module is present. */
    private static final class JwtSvids {

        static boolean provesId(Object credentials, SpiffeId id) {
            return credentials instanceof SpiffeJwtSvid svid && id.toString().equals(svid.getSubject());
        }
    }
}
