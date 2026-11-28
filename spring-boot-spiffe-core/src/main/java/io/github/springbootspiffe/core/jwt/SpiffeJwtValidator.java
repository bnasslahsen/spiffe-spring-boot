package io.github.springbootspiffe.core.jwt;

import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

import io.github.springbootspiffe.core.SpiffeIdentityException;
import io.github.springbootspiffe.core.tls.SpiffeIdMatcher;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.svid.jwtsvid.JwtSvid;

/**
 * Validates an inbound JWT-SVID: signature against the live JWT bundles, expiry, audience, then the allowed SPIFFE IDs.
 *
 * @author bnasslahsen
 */
public final class SpiffeJwtValidator {

	private final Supplier<JwtBundleSet> bundles;

	private final Set<String> audiences;

	private final SpiffeIdMatcher allowed;

	public SpiffeJwtValidator(Supplier<JwtBundleSet> bundles, Set<String> audiences, SpiffeIdMatcher allowed) {
		this.bundles = Objects.requireNonNull(bundles, "bundles");
		this.audiences = Set.copyOf(audiences);
		this.allowed = Objects.requireNonNull(allowed, "allowed");
		if (this.audiences.isEmpty()) {
			throw new IllegalArgumentException("at least one expected audience is required to validate JWT-SVIDs");
		}
	}

	public JwtSvid validate(String token) throws JwtSvidException {
		JwtBundleSet current = this.bundles.get();
		if (current == null) {
			throw new SpiffeIdentityException("no JWT bundles are available yet to validate a JWT-SVID");
		}
		JwtSvid svid;
		try {
			svid = JwtSvid.parseAndValidate(token, current, this.audiences);
		}
		catch (BundleNotFoundException | AuthorityNotFoundException ex) {
			throw new JwtSvidException(ex.getMessage(), ex);
		}
		catch (IllegalArgumentException ex) {
			throw new JwtSvidException("malformed JWT-SVID: " + ex.getMessage(), ex);
		}
		if (!this.allowed.matches(svid.getSpiffeId())) {
			throw new JwtSvidException("SPIFFE ID " + svid.getSpiffeId() + " is not allowed: " + this.allowed);
		}
		return svid;
	}
}
