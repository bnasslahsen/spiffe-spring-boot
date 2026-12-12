package io.spiffe.springboot.core;

import io.spiffe.exception.JwtSvidException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.workloadapi.JwtSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for {@link SpiffeIdentitySource#asJwtSource()}.
 *
 * @author bnasslahsen
 */
class IdentityJwtSourceTest {

    private static final String ALICE = "spiffe://example.org/alice";

    @Test
    @DisplayName("the JwtSource view serves JWT-SVIDs from the identity source's cache")
    void sharesTheCache() throws Exception {
        try (TestIdentitySource source = new TestIdentitySource(TestPki.forTrustDomain("example.org"), ALICE)) {
            JwtSource jwtSource = source.asJwtSource();

            JwtSvid first = jwtSource.fetchJwtSvid("orders");
            JwtSvid second = source.fetchJwtSvid("orders");

            assertThat(first.getSpiffeId()).hasToString(ALICE);
            assertThat(second).isSameAs(first);
            assertThat(source.jwtFetches()).isEqualTo(1);
            assertThat(jwtSource.fetchJwtSvids("orders")).containsExactly(first);
        }
    }

    @Test
    @DisplayName("the JwtSource view only issues JWT-SVIDs for the workload's own SPIFFE ID")
    void ownSubjectOnly() throws Exception {
        try (TestIdentitySource source = new TestIdentitySource(TestPki.forTrustDomain("example.org"), ALICE)) {
            JwtSource jwtSource = source.asJwtSource();

            assertThat(jwtSource.fetchJwtSvid(SpiffeId.parse(ALICE), "orders").getSpiffeId()).hasToString(ALICE);
            assertThatThrownBy(() -> jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/bob"), "orders"))
                    .isInstanceOf(JwtSvidException.class)
                    .hasMessageContaining("spiffe://example.org/bob");
        }
    }

    @Test
    @DisplayName("the JwtSource view serves the JWT bundles and leaves the identity source open when closed")
    void bundlesAndClose() throws Exception {
        try (TestIdentitySource source = new TestIdentitySource(TestPki.forTrustDomain("example.org"), ALICE)) {
            JwtSource jwtSource = source.asJwtSource();

            assertThat(jwtSource.getBundleForTrustDomain(TrustDomain.parse("example.org")).getJwtAuthorities())
                    .isNotEmpty();
            jwtSource.close();
            assertThat(source.isClosed()).isFalse();
        }
    }
}
