package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.test.internal.FakeWorkloadApiServer;
import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.workloadapi.DefaultJwtSource;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.JwtSource;
import io.spiffe.workloadapi.JwtSourceOptions;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.reactor.netty.NettyWebServer;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.web.server.reactive.context.ReactiveWebServerApplicationContext;
import org.springframework.boot.webclient.autoconfigure.WebClientSsl;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.client.WebClient;

import java.math.BigInteger;
import java.time.Duration;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * java-spiffe's own X.509 and JWT sources, on the shaded channel provider, inside a Reactor Netty app that serves mTLS
 * with the starter's {@code spiffe} bundle, all fed by one Workload API socket.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = JavaSpiffeOnReactorNettyIntegrationTest.App.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=reactive", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class JavaSpiffeOnReactorNettyIntegrationTest {

    static final String ALICE = "spiffe://example.org/ns/demo/sa/alice";

    static final TestPki PKI = TestPki.forTrustDomain("example.org");

    static final FakeWorkloadApiServer AGENT = FakeWorkloadApiServer.unixSocket();

    static {
        AGENT.pushX509(PKI, ALICE);
        AGENT.jwt(new JwtMinter("example.org"), "example.org", ALICE);
    }

    @LocalServerPort
    int port;

    @Autowired
    ReactiveWebServerApplicationContext context;

    @Autowired
    WebClient.Builder webClient;

    @Autowired
    WebClientSsl ssl;

    @Autowired
    DefaultX509Source javaSpiffeX509;

    @Autowired
    SpiffeIdentitySource starterIdentity;

    @DynamicPropertySource
    static void agent(DynamicPropertyRegistry registry) {
        registry.add("spiffe.workload-api.socket", AGENT::address);
    }

    @AfterAll
    static void stopAgent() {
        AGENT.close();
    }

    @Test
    void javaSpiffeSourcesServeRequestsOnReactorNetty() {
        assertThat(this.context.getWebServer()).isInstanceOf(NettyWebServer.class);
        // Reactor Netty's Netty and gRPC's shaded copy live side by side.
        assertThat(io.netty.channel.EventLoopGroup.class.getName())
                .isNotEqualTo(io.grpc.netty.shaded.io.netty.channel.EventLoopGroup.class.getName());

        String body = this.webClient.apply(this.ssl.fromBundle("spiffe")).build()
                .get().uri("https://localhost:" + this.port + "/java-spiffe")
                .retrieve().bodyToMono(String.class).block(Duration.ofSeconds(10));

        assertThat(body).isEqualTo("x509=" + ALICE + " jwt=" + ALICE);
    }

    @Test
    void javaSpiffeAndTheStarterBothFollowRotation() {
        BigInteger javaSpiffeSerial = this.javaSpiffeX509.getX509Svid().getLeaf().getSerialNumber();
        BigInteger starterSerial = this.starterIdentity.snapshot().leaf().getSerialNumber();
        assertThat(javaSpiffeSerial).isEqualTo(starterSerial);

        AGENT.pushX509(PKI, ALICE);

        await().atMost(Duration.ofSeconds(10)).untilAsserted(() -> {
            BigInteger rotated = this.javaSpiffeX509.getX509Svid().getLeaf().getSerialNumber();
            assertThat(rotated).isNotEqualTo(javaSpiffeSerial)
                    .isEqualTo(this.starterIdentity.snapshot().leaf().getSerialNumber());
        });
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class App {

        @Bean(destroyMethod = "close")
        DefaultX509Source javaSpiffeX509() throws Exception {
            return DefaultX509Source.newSource(DefaultX509Source.X509SourceOptions.builder()
                    .spiffeSocketPath(AGENT.address()).initTimeout(Duration.ofSeconds(5)).build());
        }

        @Bean(destroyMethod = "close")
        JwtSource javaSpiffeJwt() throws Exception {
            return DefaultJwtSource.newSource(JwtSourceOptions.builder()
                    .spiffeSocketPath(AGENT.address()).initTimeout(Duration.ofSeconds(5)).build());
        }

        @RestController
        static class JavaSpiffeController {

            private final DefaultX509Source x509;

            private final JwtSource jwt;

            JavaSpiffeController(DefaultX509Source x509, JwtSource jwt) {
                this.x509 = x509;
                this.jwt = jwt;
            }

            @GetMapping("/java-spiffe")
            Mono<String> identity() {
                // java-spiffe's JWT calls block, so they run off the Reactor Netty event loop.
                return Mono.fromCallable(() -> {
                    JwtSvid svid = this.jwt.fetchJwtSvid("demo");
                    JwtSvid validated = JwtSvid.parseAndValidate(svid.getToken(), this.jwt, Set.of("demo"));
                    return "x509=" + this.x509.getX509Svid().getSpiffeId() + " jwt=" + validated.getSpiffeId();
                }).subscribeOn(Schedulers.boundedElastic());
            }
        }
    }
}
