package io.spiffe.springboot.core.tls;

import io.spiffe.spiffeid.SpiffeId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for {@link SpiffeIdMatcher#refreshing}: an allow-list that follows its source.
 *
 * @author bnasslahsen
 */
class RefreshingSpiffeIdMatcherTest {

    private static final SpiffeId ALICE = SpiffeId.parse("spiffe://example.org/alice");

    private static final SpiffeId BOB = SpiffeId.parse("spiffe://example.org/bob");

    private final AtomicReference<List<String>> patterns = new AtomicReference<>(
            new ArrayList<>(List.of("spiffe://example.org/alice")));

    private final SpiffeIdMatcher matcher = SpiffeIdMatcher.refreshing(this.patterns::get);

    @Test
    @DisplayName("the matcher follows its source: a new list applies to the next match")
    void follows() {
        assertThat(this.matcher.matches(ALICE)).isTrue();
        assertThat(this.matcher.matches(BOB)).isFalse();
        assertThat(this.matcher).hasToString("one of [spiffe://example.org/alice]");

        this.patterns.set(List.of("spiffe://example.org/bob"));

        assertThat(this.matcher.matches(ALICE)).isFalse();
        assertThat(this.matcher.matches(BOB)).isTrue();
        assertThat(this.matcher.isAny()).isFalse();
    }

    @Test
    @DisplayName("a list changed in place is seen too")
    void changedInPlace() {
        this.patterns.get().add("spiffe://example.org/bob");

        assertThat(this.matcher.matches(BOB)).isTrue();
    }

    @Test
    @DisplayName("an empty or missing first list means any SPIFFE ID, as for a fixed matcher")
    void emptyFirstList() {
        AtomicReference<List<String>> source = new AtomicReference<>(List.of());
        SpiffeIdMatcher open = SpiffeIdMatcher.refreshing(source::get);
        assertThat(open.isAny()).isTrue();
        assertThat(open.matches(BOB)).isTrue();

        source.set(null);
        assertThat(open.isAny()).isTrue();

        source.set(List.of("spiffe://example.org/alice"));
        assertThat(open.matches(BOB)).isFalse();
    }

    @Test
    @DisplayName("a refresh that empties a non-empty list is ignored, since an empty list would accept any SPIFFE ID")
    void emptyingRefreshIsIgnored() {
        this.patterns.set(List.of());
        assertThat(this.matcher.isAny()).isFalse();
        assertThat(this.matcher.matches(BOB)).isFalse();
        assertThat(this.matcher.matches(ALICE)).isTrue();

        this.patterns.set(null);
        assertThat(this.matcher.matches(BOB)).isFalse();
    }

    @Test
    @DisplayName("an invalid new list is ignored: the last valid one stays in force, neither opened nor closed")
    void invalidRefreshKeepsTheLastValidList() {
        this.patterns.set(List.of("spiffe://example.org/bob", "bob"));
        assertThat(this.matcher.matches(ALICE)).isTrue();
        assertThat(this.matcher.matches(BOB)).isFalse();

        this.patterns.set(Arrays.asList("spiffe://example.org/bob", null));
        assertThat(this.matcher.matches(ALICE)).isTrue();
        assertThat(this.matcher.matches(BOB)).isFalse();

        this.patterns.set(List.of("spiffe://example.org/bob"));
        assertThat(this.matcher.matches(BOB)).isTrue();
    }

    @Test
    @DisplayName("an invalid first list fails at creation, as for a fixed matcher")
    void invalidFirstList() {
        assertThatThrownBy(() -> SpiffeIdMatcher.refreshing(() -> List.of("not-a-spiffe-id")))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
