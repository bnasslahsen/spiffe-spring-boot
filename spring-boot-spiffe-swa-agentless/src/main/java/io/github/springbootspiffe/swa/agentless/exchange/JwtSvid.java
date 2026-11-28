package io.github.springbootspiffe.swa.agentless.exchange;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

import io.github.springbootspiffe.swa.agentless.proto.spire.JWTSVID;

/**
 * A JWT-SVID issued by the SWA IdentityExchange service.
 *
 * @author bnasslahsen
 */
public record JwtSvid(String token, String spiffeId, Instant expiresAt, Instant issuedAt, String hint) {

	public JwtSvid {
		Objects.requireNonNull(token, "token");
		Objects.requireNonNull(spiffeId, "spiffeId");
	}

	/** Adapts the protobuf message, and checks it against the token it wrapped. */
	static JwtSvid from(JWTSVID message) {
		String token = message.getToken();
		String spiffeId = SpiffeIds.reassemble(message.getId());
		TokenClaims claims = TokenClaims.of(token);
		if (claims.subject() != null && !claims.subject().equals(spiffeId)) {
			throw new SwaServerException("swa-server issued an SVID whose token disagrees with its message: the "
					+ "message says \"" + spiffeId + "\", the sub claim says \"" + claims.subject() + "\"");
		}
		return new JwtSvid(
				token,
				spiffeId,
				timestamp(message.getExpiresAt(), claims.expiresAt()),
				timestamp(message.getIssuedAt(), claims.issuedAt()),
				message.getHint());
	}

	/** The message's value if it set one, the token's if it did not, and the epoch if neither. */
	private static Instant timestamp(long fromMessage, Instant fromToken) {
		if (fromMessage > 0) {
			return Instant.ofEpochSecond(fromMessage);
		}
		return fromToken != null ? fromToken : Instant.EPOCH;
	}

	/** True when this SVID has less than {@code margin} left, so a cache can renew before it bites. */
	public boolean expiresWithin(Duration margin) {
		return Instant.now().plus(margin).isAfter(expiresAt);
	}

	/** Deliberately overridden: a record's generated {@code toString} would put a bearer token into every log line. */
	@Override
	public String toString() {
		return "JwtSvid[spiffeId=" + spiffeId + ", expiresAt=" + expiresAt + ", token=<redacted>]";
	}
}
