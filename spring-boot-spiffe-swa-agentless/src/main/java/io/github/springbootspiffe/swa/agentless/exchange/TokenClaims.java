package io.github.springbootspiffe.swa.agentless.exchange;

import java.time.Instant;
import java.util.Date;
import java.util.Set;

import io.spiffe.exception.JwtSvidException;

/**
 * What a JWT-SVID says about itself, read from the token rather than from the message that wrapped it.
 *
 * @author bnasslahsen
 */
record TokenClaims(String subject, Instant expiresAt, Instant issuedAt) {

	/** Everything null: a token this SDK could not read, which is never by itself a failure. */
	static final TokenClaims UNREADABLE = new TokenClaims(null, null, null);

	/** Reads the token, and answers {@link #UNREADABLE} rather than throwing for any reason at all. */
	static TokenClaims of(String token) {
		try {
			io.spiffe.svid.jwtsvid.JwtSvid parsed = io.spiffe.svid.jwtsvid.JwtSvid.parseInsecure(token, Set.of());
			return new TokenClaims(parsed.getSpiffeId().toString(), instant(parsed.getExpiry()),
					instant(parsed.getIssuedAt()));
		}
		catch (JwtSvidException | RuntimeException ex) {
			return UNREADABLE;
		}
	}

	private static Instant instant(Date date) {
		return date != null ? date.toInstant() : null;
	}
}
