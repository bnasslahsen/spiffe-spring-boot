package io.spiffe.springboot.core.jwt;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.test.JwtMinter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for {@link SpiffeJwtValidator}.
 *
 * @author bnasslahsen
 */
class SpiffeJwtValidatorTest {

    private static final String ALICE = "spiffe://example.org/alice";

    private final JwtMinter minter = new JwtMinter("example.org");

    private final JwtBundleSet bundles = JwtBundleSet.of(List.of(this.minter.bundle()));

    @Test
    @DisplayName("accepts a valid token, including one without iat")
    void valid() throws Exception {
        SpiffeJwtValidator validator = new SpiffeJwtValidator(() -> this.bundles, Set.of("api"), SpiffeIdMatcher.any());
        assertThat(validator.validate(this.minter.mint(ALICE, List.of("api"), Duration.ofMinutes(5))).getSpiffeId())
                .hasToString(ALICE);
        assertThat(validator.validate(this.minter.mint(ALICE, List.of("api"), Instant.now().plusSeconds(60), false))
                .getSpiffeId()).hasToString(ALICE);
    }

    @Test
    @DisplayName("rejects wrong audience, expiry, unknown signer and disallowed subject")
    void rejects() {
        SpiffeJwtValidator validator = new SpiffeJwtValidator(() -> this.bundles, Set.of("api"),
                SpiffeIdMatcher.of("spiffe://example.org/bob"));
        SpiffeJwtValidator open = new SpiffeJwtValidator(() -> this.bundles, Set.of("api"), SpiffeIdMatcher.any());
        assertThatThrownBy(() -> open.validate(this.minter.mint(ALICE, List.of("other"), Duration.ofMinutes(5))))
                .isInstanceOf(JwtSvidException.class);
        assertThatThrownBy(() -> open.validate(this.minter.mint(ALICE, List.of("api"), Instant.now().minusSeconds(5), true)))
                .isInstanceOf(JwtSvidException.class);
        assertThatThrownBy(() -> open.validate(new JwtMinter("example.org").mint(ALICE, List.of("api"), Duration.ofMinutes(5))))
                .isInstanceOf(JwtSvidException.class);
        assertThatThrownBy(() -> validator.validate(this.minter.mint(ALICE, List.of("api"), Duration.ofMinutes(5))))
                .isInstanceOf(JwtSvidException.class).hasMessageContaining("not allowed");
        assertThatThrownBy(() -> open.validate("not-a-jwt")).isInstanceOf(JwtSvidException.class);
    }
}
