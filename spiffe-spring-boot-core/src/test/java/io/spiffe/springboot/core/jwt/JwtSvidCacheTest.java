package io.spiffe.springboot.core.jwt;

import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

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
}
