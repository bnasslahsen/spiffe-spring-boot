package io.spiffe.springboot.core.tls;

import io.spiffe.spiffeid.SpiffeId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link SpiffeIdMatcher} patterns.
 *
 * @author bnasslahsen
 */
class SpiffeIdMatcherTest {

    private static SpiffeId id(String value) {
        return SpiffeId.parse(value);
    }

    @Test
    @DisplayName("empty means any ID")
    void empty() {
        assertThat(SpiffeIdMatcher.of(java.util.List.of()).isAny()).isTrue();
        assertThat(SpiffeIdMatcher.any().matches(id("spiffe://a.org/x"))).isTrue();
        assertThat(SpiffeIdMatcher.any().matches(null)).isFalse();
    }

    @Test
    @DisplayName("exact, prefix and trust-domain patterns")
    void patterns() {
        SpiffeIdMatcher matcher = SpiffeIdMatcher.of("spiffe://a.org/ns/demo/sa/alice", "spiffe://b.org/ns/prod/*",
                "spiffe://c.org");
        assertThat(matcher.matches(id("spiffe://a.org/ns/demo/sa/alice"))).isTrue();
        assertThat(matcher.matches(id("spiffe://a.org/ns/demo/sa/alice2"))).isFalse();
        assertThat(matcher.matches(id("spiffe://b.org/ns/prod/sa/x"))).isTrue();
        assertThat(matcher.matches(id("spiffe://b.org/ns/production/sa/x"))).isFalse();
        assertThat(matcher.matches(id("spiffe://c.org/anything/at/all"))).isTrue();
        assertThat(matcher.matches(id("spiffe://d.org/x"))).isFalse();
    }

    @Test
    @DisplayName("* matches any ID, alone or beside other patterns")
    void star() {
        assertThat(SpiffeIdMatcher.of("*").isAny()).isTrue();
        assertThat(SpiffeIdMatcher.of("spiffe://a.org/x", "*").matches(SpiffeId.parse("spiffe://b.org/y"))).isTrue();
        assertThat(SpiffeIdMatcher.of("*").matches(null)).isFalse();
    }

    @Test
    @DisplayName("rejects patterns that are not SPIFFE IDs")
    void rejectsGarbage() {
        assertThatIllegalArgumentException().isThrownBy(() -> SpiffeIdMatcher.of("https://a.org/x"));
        assertThatIllegalArgumentException().isThrownBy(() -> SpiffeIdMatcher.of("alice"));
    }
}
