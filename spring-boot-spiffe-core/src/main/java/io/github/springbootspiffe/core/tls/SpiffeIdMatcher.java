package io.github.springbootspiffe.core.tls;

import java.util.Collection;
import java.util.List;
import java.util.function.Predicate;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;

/**
 * Decides which peer SPIFFE IDs are acceptable: exact IDs, whole trust domains, or path prefixes ending in /*.
 *
 * @author bnasslahsen
 */
public final class SpiffeIdMatcher implements Predicate<SpiffeId> {

	private static final SpiffeIdMatcher ANY = new SpiffeIdMatcher(List.of());

	private final List<String> patterns;

	private SpiffeIdMatcher(List<String> patterns) {
		this.patterns = List.copyOf(patterns);
	}

	/** Accepts any SPIFFE ID whose chain verified against a trusted bundle. */
	public static SpiffeIdMatcher any() {
		return ANY;
	}

	/** Each pattern is spiffe://td/exact/path, spiffe://td/prefix/*, or spiffe://td (the whole trust domain); empty means any. */
	public static SpiffeIdMatcher of(Collection<String> patterns) {
		if (patterns == null || patterns.isEmpty()) {
			return ANY;
		}
		for (String pattern : patterns) {
			validate(pattern);
		}
		return new SpiffeIdMatcher(List.copyOf(patterns));
	}

	public static SpiffeIdMatcher of(String... patterns) {
		return of(List.of(patterns));
	}

	public boolean isAny() {
		return this.patterns.isEmpty();
	}

	public boolean matches(SpiffeId id) {
		return test(id);
	}

	@Override
	public boolean test(SpiffeId id) {
		if (id == null) {
			return false;
		}
		if (isAny()) {
			return true;
		}
		String candidate = id.toString();
		for (String pattern : this.patterns) {
			if (pattern.endsWith("/*")) {
				String prefix = pattern.substring(0, pattern.length() - 1);
				if (candidate.startsWith(prefix)) {
					return true;
				}
			}
			else if (isTrustDomainOnly(pattern)) {
				if (id.getTrustDomain().equals(TrustDomain.parse(pattern))) {
					return true;
				}
			}
			else if (candidate.equals(pattern)) {
				return true;
			}
		}
		return false;
	}

	private static boolean isTrustDomainOnly(String pattern) {
		return pattern.startsWith("spiffe://") && pattern.indexOf('/', "spiffe://".length()) < 0;
	}

	private static void validate(String pattern) {
		if (pattern == null || !pattern.startsWith("spiffe://")) {
			throw new IllegalArgumentException("SPIFFE ID pattern must start with spiffe:// — got \"" + pattern + "\"");
		}
		if (isTrustDomainOnly(pattern)) {
			TrustDomain.parse(pattern);
		}
		else if (pattern.endsWith("/*")) {
			SpiffeId.parse(pattern.substring(0, pattern.length() - 2));
		}
		else {
			SpiffeId.parse(pattern);
		}
	}

	@Override
	public String toString() {
		return isAny() ? "any SPIFFE ID" : "one of " + this.patterns;
	}
}
