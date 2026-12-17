package io.spiffe.springboot.core.jwt;

import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * Tests for {@link JwtSvidCache}: half-life refresh and per-audience caching.
 *
 * @author bnasslahsen
 */
class JwtSvidCacheTest {

    private final JwtMinter minter = new JwtMinter("example.org");

    private final AtomicInteger fetches = new AtomicInteger();

    private final MutableClock clock = new MutableClock(Instant.now());

    private JwtSvid fetch(String audience, String... extra) {
        this.fetches.incrementAndGet();
        try {
            // No iat on purpose: the cache must never need it.
            String token = this.minter.mint("spiffe://example.org/alice", List.of(audience),
                    this.clock.instant().plus(Duration.ofMinutes(10)), false);
            return JwtSvid.parseInsecure(token, Set.of(audience));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    @Test
    @DisplayName("serves from cache until half-life, then refetches; works with no iat claim")
    void halfLife() {
        JwtSvidCache cache = new JwtSvidCache(this::fetch, Duration.ofMinutes(1), this.clock);
        JwtSvid first = cache.get("bob");
        this.clock.advance(Duration.ofMinutes(4));
        assertThat(cache.get("bob")).isSameAs(first);
        this.clock.advance(Duration.ofMinutes(2));
        assertThat(cache.get("bob")).isNotSameAs(first);
        assertThat(this.fetches).hasValue(2);
    }

    @Test
    @DisplayName("audience sets are cache keys regardless of order")
    void perAudience() {
        JwtSvidCache cache = new JwtSvidCache(this::fetch, Duration.ofMinutes(1), this.clock);
        cache.get("a", "b");
        cache.get("b", "a");
        cache.get("c");
        assertThat(this.fetches).hasValue(2);
    }

    @Test
    @DisplayName("a blank audience is a caller error")
    void blankAudience() {
        JwtSvidCache cache = new JwtSvidCache(this::fetch, Duration.ofMinutes(1), this.clock);
        assertThatIllegalArgumentException().isThrownBy(() -> cache.get(" "));
    }

    @Test
    @DisplayName("with a refresh executor, a token past half-life is served while one renewal runs in the background")
    void refreshAhead() {
        List<Runnable> scheduled = new ArrayList<>();
        JwtSvidCache cache = new JwtSvidCache(this::fetch, Duration.ofMinutes(1), this.clock, 16, scheduled::add);
        JwtSvid first = cache.get("bob");
        this.clock.advance(Duration.ofMinutes(6));

        assertThat(cache.get("bob")).isSameAs(first);
        assertThat(cache.get("bob")).isSameAs(first);
        assertThat(cache.peek("bob")).containsSame(first);
        assertThat(scheduled).hasSize(1);
        assertThat(this.fetches).hasValue(1);

        scheduled.remove(0).run();
        assertThat(cache.get("bob")).isNotSameAs(first);
        assertThat(this.fetches).hasValue(2);
        assertThat(scheduled).isEmpty();
    }

    @Test
    @DisplayName("inside the refresh margin the caller waits for a new token, even with a refresh executor")
    void insideTheMargin() {
        List<Runnable> scheduled = new ArrayList<>();
        JwtSvidCache cache = new JwtSvidCache(this::fetch, Duration.ofMinutes(1), this.clock, 16, scheduled::add);
        JwtSvid first = cache.get("bob");
        this.clock.advance(Duration.ofMinutes(9).plusSeconds(30));

        assertThat(cache.peek("bob")).isEmpty();
        assertThat(cache.get("bob")).isNotSameAs(first);
        assertThat(scheduled).isEmpty();
    }

    @Test
    @DisplayName("a failed background renewal keeps the current token and is tried again on the next call")
    void failedRenewal() {
        List<Runnable> scheduled = new ArrayList<>();
        AtomicBoolean down = new AtomicBoolean();
        JwtSvidCache cache = new JwtSvidCache((audience, extra) -> {
            if (down.get()) {
                throw new IllegalStateException("agent down");
            }
            return fetch(audience, extra);
        }, Duration.ofMinutes(1), this.clock, 16, scheduled::add);
        JwtSvid first = cache.get("bob");
        this.clock.advance(Duration.ofMinutes(6));
        down.set(true);

        assertThat(cache.get("bob")).isSameAs(first);
        scheduled.remove(0).run();
        assertThat(cache.get("bob")).isSameAs(first);
        assertThat(scheduled).hasSize(1);
    }

    @Test
    @DisplayName("a failed fetch propagates to the caller and nothing is cached")
    void failedFetch() {
        JwtSvidCache cache = new JwtSvidCache((audience, extra) -> {
            throw new IllegalStateException("agent down");
        }, Duration.ofMinutes(1), this.clock);
        assertThatThrownBy(() -> cache.get("bob")).isInstanceOf(IllegalStateException.class).hasMessage("agent down");
        assertThat(cache.peek("bob")).isEmpty();
    }

    @Test
    @DisplayName("concurrent callers for one audience share a single fetch, and another audience is not held up by it")
    void singleFlight() throws Exception {
        CountDownLatch slowFetchStarted = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        JwtSvidCache cache = new JwtSvidCache((audience, extra) -> {
            if (audience.equals("slow")) {
                slowFetchStarted.countDown();
                try {
                    release.await();
                } catch (InterruptedException ex) {
                    throw new IllegalStateException(ex);
                }
            }
            return fetch(audience, extra);
        }, Duration.ofMinutes(1), this.clock);
        ExecutorService callers = Executors.newFixedThreadPool(4);
        try {
            List<Future<JwtSvid>> slow = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                slow.add(callers.submit(() -> cache.get("slow")));
            }
            assertThat(slowFetchStarted.await(5, TimeUnit.SECONDS)).isTrue();

            assertThat(cache.get("fast")).isNotNull();

            release.countDown();
            JwtSvid shared = slow.get(0).get(5, TimeUnit.SECONDS);
            for (Future<JwtSvid> caller : slow) {
                assertThat(caller.get(5, TimeUnit.SECONDS)).isSameAs(shared);
            }
            assertThat(this.fetches).hasValue(2);
        } finally {
            release.countDown();
            callers.shutdownNow();
        }
    }

    @Test
    @DisplayName("the cache is bounded: beyond its size the least recently used audience is evicted")
    void bounded() {
        JwtSvidCache cache = new JwtSvidCache(this::fetch, Duration.ofMinutes(1), this.clock, 2, null);
        cache.get("a");
        cache.get("b");
        cache.get("a");
        cache.get("c");

        assertThat(cache.peek("a")).isPresent();
        assertThat(cache.peek("c")).isPresent();
        assertThat(cache.peek("b")).isEmpty();
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new JwtSvidCache(this::fetch, Duration.ofMinutes(1), this.clock, 0, null));
    }

    @Test
    @DisplayName("peek never fetches")
    void peek() {
        JwtSvidCache cache = new JwtSvidCache(this::fetch, Duration.ofMinutes(1), this.clock);
        assertThat(cache.peek("bob")).isEmpty();
        assertThat(this.fetches).hasValue(0);
        JwtSvid first = cache.get("bob");
        assertThat(cache.peek("bob")).containsSame(first);
        assertThat(this.fetches).hasValue(1);
    }

    static final class MutableClock extends Clock {

        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            this.now = this.now.plus(duration);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return this.now;
        }
    }

    /** A fetcher that blocks until released, then fails. */
    private JwtSvidCache.Fetcher blockingFailure(CountDownLatch started, CountDownLatch release) {
        return (audience, extra) -> {
            this.fetches.incrementAndGet();
            started.countDown();
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
            throw new IllegalStateException("agent down");
        };
    }

    @Test
    @DisplayName("a caller waiting on another caller's fetch gets that fetch's failure")
    void waiterSharesTheFailure() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        JwtSvidCache cache = new JwtSvidCache(blockingFailure(started, release), Duration.ofMinutes(1), this.clock);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<JwtSvid> first = pool.submit(() -> cache.get("bob"));
            assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
            FutureTask<JwtSvid> second = new FutureTask<>(() -> cache.get("bob"));
            Thread waiter = new Thread(second);
            waiter.start();
            awaitBlocked(waiter);
            release.countDown();
            assertThatThrownBy(first::get).hasCauseInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("agent down");
            assertThatThrownBy(second::get).hasCauseInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("agent down");
            assertThat(this.fetches).hasValue(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("a caller interrupted while waiting on another caller's fetch gives up and keeps its interrupt flag")
    void waiterInterrupted() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        JwtSvidCache cache = new JwtSvidCache(blockingFailure(started, release), Duration.ofMinutes(1), this.clock);
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            pool.submit(() -> cache.get("bob"));
            assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
            AtomicBoolean interruptedAfter = new AtomicBoolean();
            List<Throwable> failures = new ArrayList<>();
            Thread waiter = new Thread(() -> {
                try {
                    cache.get("bob");
                } catch (RuntimeException ex) {
                    failures.add(ex);
                    interruptedAfter.set(Thread.currentThread().isInterrupted());
                }
            });
            waiter.start();
            awaitBlocked(waiter);
            waiter.interrupt();
            waiter.join(5000);
            assertThat(failures).hasSize(1);
            assertThat(failures.get(0)).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("interrupted waiting");
            assertThat(interruptedAfter).isTrue();
        } finally {
            release.countDown();
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("a renewal the background executor refuses keeps the valid entry in service and is tried again")
    void rejectedRenewal() {
        AtomicInteger submissions = new AtomicInteger();
        JwtSvidCache cache = new JwtSvidCache(this::fetch, Duration.ofMinutes(1), this.clock,
                JwtSvidCache.DEFAULT_MAX_ENTRIES, task -> {
                    submissions.incrementAndGet();
                    throw new RejectedExecutionException("full");
                });
        JwtSvid first = cache.get("bob");
        this.clock.advance(Duration.ofMinutes(6));
        assertThat(cache.get("bob")).isSameAs(first);
        assertThat(cache.get("bob")).isSameAs(first);
        assertThat(submissions).hasValue(2);
        assertThat(this.fetches).hasValue(1);
    }

    private static void awaitBlocked(Thread thread) {
        await().atMost(Duration.ofSeconds(5)).until(() -> thread.getState() == Thread.State.WAITING
                || thread.getState() == Thread.State.TIMED_WAITING);
    }
}
