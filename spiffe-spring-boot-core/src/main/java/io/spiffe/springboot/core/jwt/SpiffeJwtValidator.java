package io.spiffe.springboot.core.jwt;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.svid.jwtsvid.JwtSvid;

import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Validates an inbound JWT-SVID: signature against the live JWT bundles, expiry, audience, then the allowed SPIFFE IDs.
 * <p>
 * Validation fails closed: every failure is reported as an exception and no SVID is returned. The token's {@code aud}
 * claim must contain <em>every</em> expected audience, not just one of them (this is how
 * {@code JwtSvid.parseAndValidate} checks audiences). The JWT bundles are read from the supplier on every call, so
 * bundle rotation applies without rebuilding the validator.
 * <p>
 * Instances are immutable and thread-safe, provided the bundle supplier is.
 *
 * @author bnasslahsen
 */
public final class SpiffeJwtValidator {

    private final Supplier<JwtBundleSet> bundles;

    private final Set<String> audiences;

    private final SpiffeIdMatcher allowed;

    /**
     * Creates a validator.
     *
     * @param bundles   supplies the current JWT bundles; called on every validation
     * @param audiences the expected audiences, copied; a token must carry all of them in its {@code aud} claim
     * @param allowed   the SPIFFE IDs accepted as token subject
     * @throws NullPointerException     if any argument is null or {@code audiences} contains null
     * @throws IllegalArgumentException if {@code audiences} is empty
     */
    public SpiffeJwtValidator(Supplier<JwtBundleSet> bundles, Set<String> audiences, SpiffeIdMatcher allowed) {
        this.bundles = Objects.requireNonNull(bundles, "bundles");
        this.audiences = Set.copyOf(audiences);
        this.allowed = Objects.requireNonNull(allowed, "allowed");
        if (this.audiences.isEmpty()) {
            throw new IllegalArgumentException("at least one expected audience is required to validate JWT-SVIDs");
        }
    }

    /**
     * Parses and validates a JWT-SVID.
     * <p>
     * Checks, through {@code JwtSvid.parseAndValidate}, the token's structure and algorithm, the expected audiences,
     * the expiry, and the signature against the authority of the current bundle for the subject's trust domain; then
     * checks the subject SPIFFE ID against the allowed IDs.
     *
     * @param token the compact-serialized JWT-SVID, for example a bearer token
     * @return the validated JWT-SVID
     * @throws JwtSvidException        if the token is blank or malformed, has expired, lacks an expected audience, has
     *                                 no bundle or authority for its trust domain, has an invalid signature, or has a
     *                                 SPIFFE ID that is not allowed
     * @throws SpiffeIdentityException if no JWT bundles are available yet (the supplier returned null)
     * @throws NullPointerException    if {@code token} is null
     */
    public JwtSvid validate(String token) throws JwtSvidException {
        JwtBundleSet current = this.bundles.get();
        if (current == null) {
            throw new SpiffeIdentityException("no JWT bundles are available yet to validate a JWT-SVID");
        }
        JwtSvid svid;
        try {
            svid = JwtSvid.parseAndValidate(token, current, this.audiences);
        } catch (BundleNotFoundException | AuthorityNotFoundException ex) {
            throw new JwtSvidException(ex.getMessage(), ex);
        } catch (IllegalArgumentException ex) {
            throw new JwtSvidException("malformed JWT-SVID: " + ex.getMessage(), ex);
        }
        if (!this.allowed.matches(svid.getSpiffeId())) {
            throw new JwtSvidException("SPIFFE ID " + svid.getSpiffeId() + " is not allowed: " + this.allowed);
        }
        return svid;
    }
}
