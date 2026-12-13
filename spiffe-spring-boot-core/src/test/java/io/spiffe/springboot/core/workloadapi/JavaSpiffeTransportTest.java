package io.spiffe.springboot.core.workloadapi;

import io.spiffe.springboot.core.workloadapi.internal.ShadedGrpcChannelProvider;
import io.spiffe.springboot.test.internal.FakeWorkloadApiServer;
import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.workloadapi.DefaultJwtSource;
import io.spiffe.workloadapi.DefaultWorkloadApiClient;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.JwtSource;
import io.spiffe.workloadapi.JwtSourceOptions;
import io.spiffe.workloadapi.WorkloadApiClient;
import io.spiffe.workloadapi.X509Context;
import io.spiffe.workloadapi.internal.GrpcChannelProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.time.Duration;
import java.util.ServiceLoader;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * java-spiffe's own Workload API client and X.509/JWT sources over a unix socket, on the shaded channel provider.
 *
 * @author bnasslahsen
 */
class JavaSpiffeTransportTest {

    private static final String ALICE = "spiffe://example.org/ns/demo/sa/alice";

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    private final JwtMinter minter = new JwtMinter("example.org");

    private FakeWorkloadApiServer server;

    @BeforeEach
    void setUp() {
        this.server = FakeWorkloadApiServer.unixSocket();
        this.server.pushX509(this.pki, ALICE);
        this.server.jwt(this.minter, "example.org", ALICE);
    }

    @AfterEach
    void tearDown() {
        this.server.close();
    }

    @Test
    void javaSpiffeFindsTheShadedProvider() {
        assertThat(ServiceLoader.load(GrpcChannelProvider.class))
                .anySatisfy(p -> assertThat(p).isInstanceOf(ShadedGrpcChannelProvider.class));
    }

    @Test
    void workloadApiClientFetchesX509AndJwtSvids() throws Exception {
        try (WorkloadApiClient client = DefaultWorkloadApiClient.newClient(DefaultWorkloadApiClient.ClientOptions
                .builder().spiffeSocketPath(this.server.address()).build())) {
            X509Context context = client.fetchX509Context();
            assertThat(context.getDefaultSvid().getSpiffeId()).isEqualTo(SpiffeId.parse(ALICE));
            assertThat(context.getX509BundleSet().getBundleForTrustDomain(TrustDomain.parse("example.org"))
                    .getX509Authorities()).isNotEmpty();

            JwtSvid svid = client.fetchJwtSvid("bob");
            assertThat(svid.getSpiffeId()).isEqualTo(SpiffeId.parse(ALICE));
            assertThat(JwtSvid.parseAndValidate(svid.getToken(), client.fetchJwtBundles(), Set.of("bob")).getSpiffeId())
                    .isEqualTo(SpiffeId.parse(ALICE));
        }
        assertThat(this.server.missingHeaderRejections()).isZero();
    }

    @Test
    void x509SourceFollowsRotation() throws Exception {
        try (DefaultX509Source source = DefaultX509Source.newSource(DefaultX509Source.X509SourceOptions.builder()
                .spiffeSocketPath(this.server.address()).initTimeout(Duration.ofSeconds(5)).build())) {
            BigInteger first = source.getX509Svid().getLeaf().getSerialNumber();
            assertThat(source.getX509Svid().getSpiffeId()).isEqualTo(SpiffeId.parse(ALICE));

            this.server.pushX509(this.pki, ALICE);

            await().atMost(Duration.ofSeconds(5))
                    .until(() -> !source.getX509Svid().getLeaf().getSerialNumber().equals(first));
        }
    }

    @Test
    void jwtSourceFetchesAndValidates() throws Exception {
        try (JwtSource source = DefaultJwtSource.newSource(JwtSourceOptions.builder()
                .spiffeSocketPath(this.server.address()).initTimeout(Duration.ofSeconds(5)).build())) {
            JwtSvid svid = source.fetchJwtSvid("bob");
            JwtSvid validated = JwtSvid.parseAndValidate(svid.getToken(), source, Set.of("bob"));
            assertThat(validated.getSpiffeId()).isEqualTo(SpiffeId.parse(ALICE));
            assertThat(validated.getAudience()).containsExactly("bob");
        }
    }
}
