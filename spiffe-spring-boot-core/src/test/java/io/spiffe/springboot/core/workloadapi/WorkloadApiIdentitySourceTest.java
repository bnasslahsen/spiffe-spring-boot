package io.spiffe.springboot.core.workloadapi;

import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.test.FakeWorkloadApiServer;
import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * Tests for {@link WorkloadApiIdentitySource}: first SVID, timeout, rotation and federated bundles.
 *
 * @author bnasslahsen
 */
class WorkloadApiIdentitySourceTest {

    private static final String ALICE = "spiffe://example.org/ns/demo/sa/alice";

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    private FakeWorkloadApiServer server;

    private WorkloadApiIdentitySource source;

    @AfterEach
    void tearDown() {
        if (this.source != null) {
            this.source.close();
        }
        if (this.server != null) {
            this.server.close();
        }
    }

    private WorkloadApiIdentitySource connectInProcess(Duration initTimeout) {
        WorkloadApiIdentitySource.Options options = new WorkloadApiIdentitySource.Options(initTimeout,
                Duration.ofSeconds(30), Duration.ofSeconds(5), null, Duration.ofMillis(200));
        return new WorkloadApiIdentitySource(this.server.inProcessChannel(), null, options, "in-process");
    }

    @Test
    @DisplayName("blocks for the first SVID, then exposes the ID, the chain and the bundle")
    void firstSvid() {
        this.server = FakeWorkloadApiServer.inProcess();
        this.server.pushX509(this.pki, ALICE);
        this.source = connectInProcess(Duration.ofSeconds(5));
        assertThat(this.source.spiffeId()).hasToString(ALICE);
        assertThat(this.source.sourceType()).isEqualTo("workload-api");
        assertThat(this.source.x509Bundles().getBundles()).containsKey(TrustDomain.parse("example.org"));
        assertThat(this.server.missingHeaderRejections()).isZero();
    }

    @Test
    @DisplayName("fails startup with a clear message when the agent never answers")
    void initTimeout() {
        this.server = FakeWorkloadApiServer.inProcess();
        Duration timeout = Duration.ofMillis(300);
        assertThatThrownBy(() -> connectInProcess(timeout))
                .isInstanceOf(SpiffeIdentityException.class)
                .hasMessageContaining("no X.509 SVID");
    }

    @Test
    @DisplayName("a rotation replaces the snapshot and reaches listeners")
    void rotation() {
        this.server = FakeWorkloadApiServer.inProcess();
        this.server.pushX509(this.pki, ALICE);
        this.source = connectInProcess(Duration.ofSeconds(5));
        List<X509Snapshot> seen = new CopyOnWriteArrayList<>();
        this.source.addListener(seen::add);
        var before = this.source.x509Svid().getLeaf().getSerialNumber();
        TestPki.Issued rotated = this.server.pushX509(this.pki, ALICE);
        await().atMost(Duration.ofSeconds(5)).until(() -> !seen.isEmpty());
        assertThat(this.source.x509Svid().getLeaf().getSerialNumber()).isEqualTo(rotated.leaf().getSerialNumber())
                .isNotEqualTo(before);
    }

    @Test
    @DisplayName("federated bundles are added to the bundle set")
    void federatedBundles() {
        TestPki partner = TestPki.forTrustDomain("partner.org");
        this.server = FakeWorkloadApiServer.inProcess();
        this.server.pushX509(this.pki, ALICE, partner);
        this.source = connectInProcess(Duration.ofSeconds(5));
        assertThat(this.source.x509Bundles().getBundles()).containsKeys(TrustDomain.parse("example.org"),
                TrustDomain.parse("partner.org"));
    }

    @Test
    @DisplayName("JWT-SVIDs come from the agent once and are then cached per audience")
    void jwtSvidsAreCached() {
        this.server = FakeWorkloadApiServer.inProcess();
        this.server.pushX509(this.pki, ALICE);
        this.server.jwt(new JwtMinter("example.org"), "example.org", ALICE);
        this.source = connectInProcess(Duration.ofSeconds(5));
        JwtSvid first = this.source.fetchJwtSvid("bob");
        JwtSvid second = this.source.fetchJwtSvid("bob");
        this.source.fetchJwtSvid("carol");
        assertThat(first.getSpiffeId()).hasToString(ALICE);
        assertThat(first.getAudience()).containsExactly("bob");
        assertThat(second.getToken()).isEqualTo(first.getToken());
        assertThat(this.server.jwtSvidRequests()).isEqualTo(2);
    }

    @Test
    @DisplayName("JWT bundles are watched so inbound JWT-SVIDs can be validated")
    void jwtBundles() {
        this.server = FakeWorkloadApiServer.inProcess();
        this.server.pushX509(this.pki, ALICE);
        this.server.jwt(new JwtMinter("example.org"), "example.org", ALICE);
        this.source = connectInProcess(Duration.ofSeconds(5));
        await().atMost(Duration.ofSeconds(5)).until(() -> this.source.jwtBundles().isPresent());
        assertThat(this.source.jwtBundles().get().getBundles()).containsKey(TrustDomain.parse("example.org"));
    }

    @Test
    @DisplayName("a real unix socket works on this OS (epoll on Linux, NIO elsewhere) and survives an agent restart")
    void unixSocketAndReconnect() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE);
        this.source = WorkloadApiIdentitySource.connect(WorkloadApiAddress.parse(this.server.address()),
                new WorkloadApiIdentitySource.Options(Duration.ofSeconds(10), Duration.ofSeconds(30),
                        Duration.ofSeconds(5), null, Duration.ofMillis(300)));
        assertThat(this.source.spiffeId()).hasToString(ALICE);

        this.server.stop();
        this.server.start();
        TestPki.Issued afterRestart = this.server.pushX509(this.pki, ALICE);
        await().atMost(Duration.ofSeconds(15)).until(() -> this.source.x509Svid().getLeaf().getSerialNumber()
                .equals(afterRestart.leaf().getSerialNumber()));
    }
}
