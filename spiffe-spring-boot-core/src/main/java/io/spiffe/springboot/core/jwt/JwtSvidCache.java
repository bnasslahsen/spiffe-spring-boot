package io.spiffe.springboot.core.jwt;

import io.spiffe.svid.jwtsvid.JwtSvid;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Bounded per-audience-set JWT-SVID cache; renews at half-life or inside the refresh margin, whichever comes first, and
 * never reads iat.
 * <p>
 * Entries are keyed by the set of audiences, so the order of the audiences does not matter. An entry is <em>fresh</em>
 * while the current time is before the midpoint between the moment the cache fetched it (measured with the cache's
 * clock) and the SVID's {@code exp}, and <em>usable</em> while it is more than the refresh margin before {@code exp}.
 * <ul>
 * <li>A fresh entry is returned as is.</li>
 * <li>An entry that is usable but no longer fresh is returned too, while one renewal runs on the refresh executor, so
 * callers do not wait for the backend. A cache created without a refresh executor renews it on the calling thread
 * instead and returns the new JWT-SVID.</li>
 * <li>With no usable entry, the caller fetches one and waits for it.</li>
 * </ul>
 * There is at most one fetch in flight per audience set: concurrent callers that need to wait share its result or its
 * failure, for one minute at most, and callers for other audience sets are never held up by it. If a fetch fails, its
 * exception propagates to the callers waiting for it and the previous entry, if any, is kept; a failed background
 * renewal is logged as a warning and tried again on the next call.
 * <p>
 * The cache holds at most its maximum number of entries and evicts the least recently used one beyond that, so
 * audiences taken from request data cannot grow it without limit. It is thread-safe.
 * <p>
 * It exists beside java-spiffe's {@code io.spiffe.workloadapi.CachedJwtSource} because that class renews at half-life
 * with no refresh margin, measures the lifetime from the token's {@code iat} (which an issuer may backdate) where this
 * cache uses the fetch time, opens its own JWT bundles watch next to the identity source's, and sets no deadline on
 * the fetch, where this cache wraps a fetcher that bounds the call.
 *
 * @author bnasslahsen
 */
public final class JwtSvidCache {

    /** Entries kept when no maximum is given. */
    public static final int DEFAULT_MAX_ENTRIES = 256;

    private static final Logger log = Logger.getLogger(JwtSvidCache.class.getName());

    // A caller joining another's fetch waits this long at most, so a fetcher that hangs cannot block every later call.
    private static final Duration MAX_WAIT = Duration.ofMinutes(1);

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

    private record Cached(JwtSvid svid, Instant fetchedAt, Instant expiresAt) {
    }

    private final Fetcher fetcher;

    private final Duration refreshMargin;

    private final Clock clock;

    private final Executor refresher;

    // Access-ordered and guarded by its own monitor; never held during a fetch.
    private final Map<SortedSet<String>, Cached> entries;

    private final Map<SortedSet<String>, CompletableFuture<Cached>> inFlight = new ConcurrentHashMap<>();

    /**
     * Creates a cache that measures time with the system UTC clock and renews on the calling thread.
     *
     * @param fetcher       the backend call used on a cache miss or renewal
     * @param refreshMargin renew an entry when it is this close to expiry
     * @throws NullPointerException if {@code fetcher} or {@code refreshMargin} is null
     */
    public JwtSvidCache(Fetcher fetcher, Duration refreshMargin) {
        this(fetcher, refreshMargin, Clock.systemUTC());
    }

    /**
     * Creates a cache that measures time with the given clock and renews on the calling thread.
     *
     * @param fetcher       the backend call used on a cache miss or renewal
     * @param refreshMargin renew an entry when it is this close to expiry
     * @param clock         the clock used to timestamp fetches and decide freshness
     * @throws NullPointerException if any argument is null
     */
    public JwtSvidCache(Fetcher fetcher, Duration refreshMargin, Clock clock) {
        this(fetcher, refreshMargin, clock, DEFAULT_MAX_ENTRIES, null);
    }

    /**
     * Creates a bounded cache that renews usable entries on the given executor.
     *
     * @param fetcher       the backend call used on a cache miss or renewal
     * @param refreshMargin renew an entry when it is this close to expiry
     * @param clock         the clock used to timestamp fetches and decide freshness
     * @param maxEntries    the number of audience sets kept; the least recently used one is evicted beyond it
     * @param refresher     runs the renewal of an entry that is past half-life but still usable; {@code null} to renew
     *                      on the calling thread. The cache does not shut it down.
     * @throws NullPointerException     if {@code fetcher}, {@code refreshMargin} or {@code clock} is null
     * @throws IllegalArgumentException if {@code maxEntries} is less than 1
     */
    public JwtSvidCache(Fetcher fetcher, Duration refreshMargin, Clock clock, int maxEntries, Executor refresher) {
        this.fetcher = Objects.requireNonNull(fetcher, "fetcher");
        this.refreshMargin = Objects.requireNonNull(refreshMargin, "refreshMargin");
        this.clock = Objects.requireNonNull(clock, "clock");
        if (maxEntries < 1) {
            throw new IllegalArgumentException("the JWT-SVID cache needs room for at least one entry, got " + maxEntries);
        }
        this.refresher = refresher;
        this.entries = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<SortedSet<String>, Cached> eldest) {
                return size() > maxEntries;
            }
        };
    }

    /**
     * Returns a JWT-SVID for the given audiences, fetching a new one when none is cached or the cached one can no
     * longer be used.
     *
     * @param audience       the required audience; must not be null or blank
     * @param extraAudiences further audiences; may be null or empty, must not contain null
     * @return the cached or newly fetched JWT-SVID
     * @throws IllegalArgumentException if {@code audience} is null or blank
     * @throws RuntimeException         any exception thrown by the {@link Fetcher}, unchanged
     */
    public JwtSvid get(String audience, String... extraAudiences) {
        SortedSet<String> key = key(audience, extraAudiences);
        Cached cached = cached(key, audience, extraAudiences);
        return (cached != null) ? cached.svid() : load(key, audience, extraAudiences).svid();
    }

    /**
     * Returns the cached JWT-SVID for the given audiences without ever calling the backend on the calling thread.
     * <p>
     * A usable entry that is past half-life is returned and renewed on the refresh executor, as {@link #get} does.
     * For callers that must not block, such as a reactive pipeline: on an empty result they call
     * {@link #get(String, String...)} from a thread that may.
     *
     * @param audience       the required audience; must not be null or blank
     * @param extraAudiences further audiences; may be null or empty, must not contain null
     * @return the cached JWT-SVID, or empty when {@link #get(String, String...)} would have to fetch one
     * @throws IllegalArgumentException if {@code audience} is null or blank
     */
    public Optional<JwtSvid> peek(String audience, String... extraAudiences) {
        Cached cached = cached(key(audience, extraAudiences), audience, extraAudiences);
        return Optional.ofNullable(cached).map(Cached::svid);
    }

    /**
     * Discards every cached JWT-SVID, so the next {@link #get(String, String...)} call for any audience set fetches a
     * new one.
     */
    public void clear() {
        synchronized (this.entries) {
            this.entries.clear();
        }
    }

    private static SortedSet<String> key(String audience, String... extraAudiences) {
        if (audience == null || audience.isBlank()) {
            throw new IllegalArgumentException("a JWT-SVID needs an audience");
        }
        SortedSet<String> key = new TreeSet<>();
        key.add(audience);
        if (extraAudiences != null) {
            key.addAll(Arrays.asList(extraAudiences));
        }
        return key;
    }

    /** The entry for the key if it is still before half-life, or null. */
    private Cached fresh(SortedSet<String> key) {
        Cached entry;
        synchronized (this.entries) {
            entry = this.entries.get(key);
        }
        if (entry == null) {
            return null;
        }
        Duration lifetime = Duration.between(entry.fetchedAt(), entry.expiresAt());
        return this.clock.instant().isBefore(entry.fetchedAt().plus(lifetime.dividedBy(2))) ? entry : null;
    }

    /** The entry to serve without waiting, or null when the caller has to fetch one. */
    private Cached cached(SortedSet<String> key, String audience, String... extraAudiences) {
        Cached entry;
        synchronized (this.entries) {
            entry = this.entries.get(key);
        }
        if (entry == null) {
            return null;
        }
        Instant now = this.clock.instant();
        if (!now.plus(this.refreshMargin).isBefore(entry.expiresAt())) {
            return null;
        }
        Duration lifetime = Duration.between(entry.fetchedAt(), entry.expiresAt());
        if (now.isBefore(entry.fetchedAt().plus(lifetime.dividedBy(2)))) {
            return entry;
        }
        if (this.refresher == null) {
            return null;
        }
        refreshInBackground(key, audience, extraAudiences);
        return entry;
    }

    private Cached load(SortedSet<String> key, String audience, String... extraAudiences) {
        CompletableFuture<Cached> mine = new CompletableFuture<>();
        CompletableFuture<Cached> running = this.inFlight.putIfAbsent(key, mine);
        if (running != null) {
            return await(running, key);
        }
        // A fetch for this key may have finished between the caller's miss and taking the slot: reuse its entry.
        Cached fresh = fresh(key);
        if (fresh != null) {
            this.inFlight.remove(key, mine);
            mine.complete(fresh);
            return fresh;
        }
        return fetch(key, mine, audience, extraAudiences);
    }

    private void refreshInBackground(SortedSet<String> key, String audience, String... extraAudiences) {
        CompletableFuture<Cached> mine = new CompletableFuture<>();
        if (this.inFlight.putIfAbsent(key, mine) != null) {
            return;
        }
        try {
            this.refresher.execute(() -> {
                try {
                    fetch(key, mine, audience, extraAudiences);
                } catch (RuntimeException ex) {
                    log.log(Level.WARNING, ex, () -> "could not renew the JWT-SVID for " + key + " ahead of time");
                }
            });
        } catch (RejectedExecutionException ex) {
            this.inFlight.remove(key, mine);
            mine.completeExceptionally(ex);
        }
    }

    /** Runs the one fetch for a key that {@code mine} stands for, and publishes its result to the callers waiting. */
    private Cached fetch(SortedSet<String> key, CompletableFuture<Cached> mine, String audience, String... extraAudiences) {
        try {
            JwtSvid svid = this.fetcher.fetch(audience, extraAudiences);
            Cached entry = new Cached(svid, this.clock.instant(), svid.getExpiry().toInstant());
            synchronized (this.entries) {
                this.entries.put(key, entry);
            }
            mine.complete(entry);
            return entry;
        } catch (RuntimeException ex) {
            mine.completeExceptionally(ex);
            throw ex;
        } finally {
            // An Error is not caught, but the callers waiting on this fetch must still be released.
            if (!mine.isDone()) {
                mine.completeExceptionally(new IllegalStateException("the JWT-SVID fetch failed with an error"));
            }
            this.inFlight.remove(key, mine);
        }
    }

    private static Cached await(CompletableFuture<Cached> running, SortedSet<String> key) {
        try {
            return running.get(MAX_WAIT.toMillis(), TimeUnit.MILLISECONDS);
        } catch (ExecutionException | CompletionException ex) {
            if (ex.getCause() instanceof RuntimeException cause) {
                throw cause;
            }
            if (ex.getCause() instanceof Error cause) {
                throw cause;
            }
            throw new IllegalStateException(ex.getCause());
        } catch (TimeoutException ex) {
            throw new IllegalStateException("gave up waiting " + MAX_WAIT + " for the JWT-SVID fetch for " + key, ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted waiting for the JWT-SVID fetch for " + key, ex);
        }
    }
}
