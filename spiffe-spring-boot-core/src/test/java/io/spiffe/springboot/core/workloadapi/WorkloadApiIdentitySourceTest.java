package io.spiffe.springboot.core.workloadapi;

import com.google.protobuf.ByteString;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.test.internal.FakeWorkloadApiServer;
import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.workloadapi.grpc.Workload;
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
 * Tests for {@link WorkloadApiIdentitySource}: first SVID, timeout, rotation, federated bundles, SVID hints and JWT-SVIDs.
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

    private WorkloadApiIdentitySource connect(Duration initTimeout) {
        return connect(initTimeout, null);
    }

    private WorkloadApiIdentitySource connect(Duration initTimeout, String svidHint) {
        WorkloadApiIdentitySource.Options options = new WorkloadApiIdentitySource.Options(initTimeout,
                Duration.ofSeconds(30), Duration.ofSeconds(5), svidHint, Duration.ofMillis(200));
        return WorkloadApiIdentitySource.connect(WorkloadApiAddress.parse(this.server.address()), options);
    }

    @Test
    @DisplayName("blocks for the first SVID, then exposes the ID, the chain and the bundle")
    void firstSvid() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE);
        this.source = connect(Duration.ofSeconds(5));
        assertThat(this.source.spiffeId()).hasToString(ALICE);
        assertThat(this.source.sourceType()).isEqualTo("workload-api");
        assertThat(this.source.x509Bundles().getBundles()).containsKey(TrustDomain.parse("example.org"));
        assertThat(this.server.missingHeaderRejections()).isZero();
    }

    @Test
    @DisplayName("fails startup with a clear message when the agent never answers")
    void initTimeout() {
        this.server = FakeWorkloadApiServer.unixSocket();
        Duration timeout = Duration.ofMillis(300);
        assertThatThrownBy(() -> connect(timeout))
                .isInstanceOf(SpiffeIdentityException.class)
                .hasMessageContaining("no X.509 SVID");
    }

    @Test
    @DisplayName("the startup failure says that the agent refused the workload")
    void initTimeoutNamesTheRefusal() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.refuseX509();
        Duration timeout = Duration.ofMillis(300);
        assertThatThrownBy(() -> connect(timeout))
                .isInstanceOf(SpiffeIdentityException.class)
                .hasMessageContaining("no X.509 SVID")
                .hasMessageContaining("PERMISSION_DENIED: no identity issued");
    }

    @Test
    @DisplayName("the startup failure says that nothing listens on the socket")
    void initTimeoutNamesTheConnectionFailure() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.stop();
        Duration timeout = Duration.ofMillis(300);
        assertThatThrownBy(() -> connect(timeout))
                .isInstanceOf(SpiffeIdentityException.class)
                .hasMessageContaining("no X.509 SVID")
                // The rest of the message depends on the platform's transport.
                .hasMessageContaining("Error fetching X509Context");
    }

    @Test
    @DisplayName("a rotation replaces the snapshot and reaches listeners")
    void rotation() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE);
        this.source = connect(Duration.ofSeconds(5));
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
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE, partner);
        this.source = connect(Duration.ofSeconds(5));
        assertThat(this.source.x509Bundles().getBundles()).containsKeys(TrustDomain.parse("example.org"),
                TrustDomain.parse("partner.org"));
    }

    @Test
    @DisplayName("JWT-SVIDs come from the agent once and are then cached per audience")
    void jwtSvidsAreCached() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE);
        this.server.jwt(new JwtMinter("example.org"), "example.org", ALICE);
        this.source = connect(Duration.ofSeconds(5));
        JwtSvid first = this.source.fetchJwtSvid("bob");
        JwtSvid second = this.source.fetchJwtSvid("bob");
        this.source.fetchJwtSvid("carol");
        assertThat(first.getSpiffeId()).hasToString(ALICE);
        assertThat(first.getAudience()).containsExactly("bob");
        assertThat(second.getToken()).isEqualTo(first.getToken());
        assertThat(this.server.jwtSvidRequests()).isEqualTo(2);
    }

    @Test
    @DisplayName("a JWT-SVID is fetched for the X.509 SVID's SPIFFE ID, not for the agent's default identity")
    void jwtSvidFollowsTheX509Identity() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE);
        this.server.jwt(new JwtMinter("example.org"), "example.org", "spiffe://example.org/ns/demo/sa/other");
        this.source = connect(Duration.ofSeconds(5));
        assertThat(this.source.fetchJwtSvid("bob").getSpiffeId()).hasToString(ALICE);
    }

    @Test
    @DisplayName("JWT bundles are watched so inbound JWT-SVIDs can be validated")
    void jwtBundles() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE);
        this.server.jwt(new JwtMinter("example.org"), "example.org", ALICE);
        this.source = connect(Duration.ofSeconds(5));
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

    @Test
    @DisplayName("spiffe.svid-hint picks the SVID with that hint; an unknown hint never yields an identity")
    void svidHint() {
        this.server = FakeWorkloadApiServer.unixSocket();
        String bob = "spiffe://example.org/ns/demo/sa/bob";
        this.server.pushX509(Workload.X509SVIDResponse.newBuilder()
                .addSvids(svid(ALICE, "external"))
                .addSvids(svid(bob, "internal"))
                .build());
        this.source = connect(Duration.ofSeconds(5), "internal");
        assertThat(this.source.spiffeId()).hasToString(bob);
        Duration timeout = Duration.ofMillis(300);
        assertThatThrownBy(() -> connect(timeout, "missing"))
                .isInstanceOf(SpiffeIdentityException.class)
                .hasMessageContaining("no X.509 SVID");
    }

    @Test
    @DisplayName("a refused JWT-SVID fails with the agent's reason")
    void jwtSvidRefused() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE);
        this.source = connect(Duration.ofSeconds(5));
        assertThatThrownBy(() -> this.source.fetchJwtSvid("bob"))
                .isInstanceOf(SpiffeIdentityException.class)
                .hasMessageContaining("refused a JWT-SVID for bob")
                .hasMessageContaining("no identity issued");
    }

    @Test
    @DisplayName("close is idempotent, and the description names the endpoint")
    void closeTwice() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE);
        this.source = connect(Duration.ofSeconds(5));
        assertThat(this.source.description()).isEqualTo(WorkloadApiAddress.parse(this.server.address()).toString());
        this.source.close();
        this.source.close();
    }

    @Test
    @DisplayName("default options match the documented values")
    void defaultOptions() {
        WorkloadApiIdentitySource.Options defaults = WorkloadApiIdentitySource.Options.defaults();
        assertThat(defaults.initTimeout()).isEqualTo(Duration.ofSeconds(30));
        assertThat(defaults.jwtRefreshMargin()).isEqualTo(Duration.ofMinutes(1));
        assertThat(defaults.jwtFetchTimeout()).isEqualTo(Duration.ofSeconds(10));
        assertThat(defaults.svidHint()).isNull();
        assertThat(defaults.maxBackoff()).isEqualTo(Duration.ofSeconds(30));
    }

    private Workload.X509SVID svid(String spiffeId, String hint) {
        TestPki.Issued issued = this.pki.issue(spiffeId);
        return Workload.X509SVID.newBuilder().setSpiffeId(spiffeId).setHint(hint)
                .setX509Svid(ByteString.copyFrom(issued.chainDer()))
                .setX509SvidKey(ByteString.copyFrom(issued.keyPkcs8()))
                .setBundle(ByteString.copyFrom(this.pki.caDer()))
                .build();
    }
}
