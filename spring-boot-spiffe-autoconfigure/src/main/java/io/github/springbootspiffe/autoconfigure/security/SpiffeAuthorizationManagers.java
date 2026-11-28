package io.github.springbootspiffe.autoconfigure.security;

import java.util.List;
import java.util.function.Supplier;

import io.github.springbootspiffe.core.tls.SpiffeIdMatcher;
import io.spiffe.spiffeid.SpiffeId;

import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;

/**
 * Authorization rules on the caller's SPIFFE ID, which is the principal name for both x509 and JWT-SVID authentication.
 *
 * @author bnasslahsen
 */
public final class SpiffeAuthorizationManagers {

	private SpiffeAuthorizationManagers() {
	}

	/** Grants when the authenticated SPIFFE ID matches one of the patterns (exact, prefix/*, or trust domain). */
	public static <T> AuthorizationManager<T> hasSpiffeId(String... patterns) {
		SpiffeIdMatcher matcher = SpiffeIdMatcher.of(List.of(patterns));
		return new AuthorizationManager<>() {
			@Override
			public AuthorizationResult authorize(Supplier<? extends Authentication> authentication, T object) {
				return new AuthorizationDecision(matches(authentication.get(), matcher));
			}
		};
	}

	/** Grants any caller whose SPIFFE ID belongs to the given trust domain. */
	public static <T> AuthorizationManager<T> inTrustDomain(String trustDomain) {
		return hasSpiffeId(trustDomain.startsWith("spiffe://") ? trustDomain : "spiffe://" + trustDomain);
	}

	static boolean matches(Authentication authentication, SpiffeIdMatcher matcher) {
		if (authentication == null || !authentication.isAuthenticated() || authentication.getName() == null) {
			return false;
		}
		try {
			return matcher.matches(SpiffeId.parse(authentication.getName()));
		}
		catch (RuntimeException ex) {
			return false;
		}
	}
}
