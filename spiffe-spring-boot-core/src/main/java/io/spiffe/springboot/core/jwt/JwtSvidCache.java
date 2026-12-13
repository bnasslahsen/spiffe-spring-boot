package io.spiffe.springboot.core.jwt;

import io.spiffe.svid.jwtsvid.JwtSvid;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Per-audience-set JWT-SVID cache; renews at half-life or inside the refresh margin, whichever comes first, and never
 * reads iat.
 * <p>
 * Entries are keyed by the set of audiences, so the order of the audiences does not matter. An entry stays fresh while
 * the current time is both before the midpoint between the moment the cache fetched it (measured with the cache's
 * clock) and the SVID's {@code exp}, and more than the refresh margin before {@code exp}; otherwise the next
 * {@link #get(String, String...)} fetches a new one.
 * <p>
 * The cache is thread-safe. The fetch runs inside {@link ConcurrentHashMap#compute}, so concurrent requests for the
 * same audience set wait for a single fetch. If the fetch fails, the exception propagates and the previous entry, if
 * any, is kept but is still not fresh. Entries are only removed by {@link #clear()}.
 * <p>
 * It exists beside java-spiffe's {@code io.spiffe.workloadapi.CachedJwtSource} because that class renews at half-life
 * with no refresh margin, measures the lifetime from the token's {@code iat} (which an issuer may backdate) where this
 * cache uses the fetch time, opens its own JWT bundles watch next to the identity source's, and sets no deadline on
 * the fetch, where this cache wraps a fetcher that bounds the call.
 *
 * @author bnasslahsen
 */
public final class JwtSvidCache {

    /** The backend call the cache wraps. */
    @FunctionalInterface
    public interface Fetcher {

        /**
         * Fetches a new JWT-SVID from the backend.
         *
         * @param audience       the first audience, as passed to {@link JwtSvidCache#get(String, String...)}
         * @param extraAudiences further audiences, as passed to {@link JwtSvidCache#get(String, String...)}; may be
         *                       null
         * @return the new JWT-SVID; must not be null and must carry an expiry
         */
        JwtSvid fetch(String audience, String... extraAudiences);
    }

    private record Entry(JwtSvid svid, Instant fetchedAt, Instant expiresAt) {
    }

    private final Fetcher fetcher;

    private final Duration refreshMargin;

    private final Clock clock;

    private final Map<SortedSet<String>, Entry> entries = new ConcurrentHashMap<>();

    /**
     * Creates a cache that measures time with the system UTC clock.
     *
     * @param fetcher       the backend call used on a cache miss or renewal
     * @param refreshMargin renew an entry when it is this close to expiry
     * @throws NullPointerException if {@code fetcher} or {@code refreshMargin} is null
     */
    public JwtSvidCache(Fetcher fetcher, Duration refreshMargin) {
        this(fetcher, refreshMargin, Clock.systemUTC());
    }

    /**
     * Creates a cache that measures time with the given clock.
     *
     * @param fetcher       the backend call used on a cache miss or renewal
     * @param refreshMargin renew an entry when it is this close to expiry
     * @param clock         the clock used to timestamp fetches and decide freshness
     * @throws NullPointerException if any argument is null
     */
    public JwtSvidCache(Fetcher fetcher, Duration refreshMargin, Clock clock) {
        this.fetcher = Objects.requireNonNull(fetcher, "fetcher");
        this.refreshMargin = Objects.requireNonNull(refreshMargin, "refreshMargin");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Returns a fresh JWT-SVID for the given audiences, fetching a new one when none is cached or the cached one is due
     * for renewal.
     *
     * @param audience       the required audience; must not be null or blank
     * @param extraAudiences further audiences; may be null or empty, must not contain null
     * @return the cached or newly fetched JWT-SVID
     * @throws IllegalArgumentException if {@code audience} is null or blank
     * @throws RuntimeException         any exception thrown by the {@link Fetcher}, unchanged
     */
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

    /**
     * Discards every cached JWT-SVID, so the next {@link #get(String, String...)} call for any audience set fetches a
     * new one.
     */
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
