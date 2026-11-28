package io.github.springbootspiffe.core.jwt;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

import io.spiffe.svid.jwtsvid.JwtSvid;

/**
 * Per-audience-set JWT-SVID cache; renews at half-life or inside the refresh margin, whichever comes first, and never reads iat.
 *
 * @author bnasslahsen
 */
public final class JwtSvidCache {

	/** The backend call the cache wraps. */
	@FunctionalInterface
	public interface Fetcher {

		JwtSvid fetch(String audience, String... extraAudiences);
	}

	private record Entry(JwtSvid svid, Instant fetchedAt, Instant expiresAt) {
	}

	private final Fetcher fetcher;

	private final Duration refreshMargin;

	private final Clock clock;

	private final Map<SortedSet<String>, Entry> entries = new ConcurrentHashMap<>();

	public JwtSvidCache(Fetcher fetcher, Duration refreshMargin) {
		this(fetcher, refreshMargin, Clock.systemUTC());
	}

	public JwtSvidCache(Fetcher fetcher, Duration refreshMargin, Clock clock) {
		this.fetcher = Objects.requireNonNull(fetcher, "fetcher");
		this.refreshMargin = Objects.requireNonNull(refreshMargin, "refreshMargin");
		this.clock = Objects.requireNonNull(clock, "clock");
	}

	public JwtSvid get(String audience, String... extraAudiences) {
		if (audience == null || audience.isBlank()) {
			throw new IllegalArgumentException("a JWT-SVID needs an audience");
		}
		SortedSet<String> key = new TreeSet<>();
		key.add(audience);
		if (extraAudiences != null) {
			key.addAll(java.util.Arrays.asList(extraAudiences));
		}
		return this.entries.compute(key, (k, existing) -> fresh(existing) ? existing : load(audience, extraAudiences)).svid();
	}

	public void clear() {
		this.entries.clear();
	}

	private boolean fresh(Entry entry) {
		if (entry == null) {
			return false;
		}
		Instant now = this.clock.instant();
		Duration lifetime = Duration.between(entry.fetchedAt(), entry.expiresAt());
		Instant halfLife = entry.fetchedAt().plus(lifetime.dividedBy(2));
		return now.isBefore(halfLife) && now.plus(this.refreshMargin).isBefore(entry.expiresAt());
	}

	private Entry load(String audience, String... extraAudiences) {
		JwtSvid svid = this.fetcher.fetch(audience, extraAudiences);
		return new Entry(svid, this.clock.instant(), svid.getExpiry().toInstant());
	}
}
