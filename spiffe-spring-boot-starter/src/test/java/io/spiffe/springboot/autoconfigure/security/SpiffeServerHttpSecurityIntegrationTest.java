package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.net.http.HttpResponse;
import java.util.List;

import static io.spiffe.springboot.autoconfigure.security.SpiffeServerHttpSecurity.spiffeX509;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The WebFlux counterpart: {@code http.x509(spiffeX509(...))} authenticates workloads by their SVID on Reactor Netty.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = SpiffeServerHttpSecurityIntegrationTest.App.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=reactive", "server.ssl.bundle=spiffe", "server.ssl.client-auth=want" })
class SpiffeServerHttpSecurityIntegrationTest {

    static final TestPki PKI = TestPki.forTrustDomain("example.org");

    static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    static final String CAROL = "spiffe://example.org/ns/ops/sa/carol";

    @LocalServerPort
    int port;

    @Autowired
    TestIdentitySource server;

    private HttpResponse<String> call(String path, String spiffeId) throws Exception {
        return SecurityTestClient.call("https://localhost:" + this.port + path, this.server,
                spiffeId != null ? new TestIdentitySource(PKI, spiffeId) : null, null);
    }

    @Test
    @DisplayName("a workload is authenticated by its SVID and its authorities come from its SPIFFE ID")
    void workload() throws Exception {
        HttpResponse<String> bob = call("/whoami", BOB);
        assertThat(bob.statusCode()).isEqualTo(200);
        assertThat(bob.body()).isEqualTo(BOB + " [ROLE_WORKLOAD]");

        assertThat(call("/admin", CAROL).statusCode()).isEqualTo(200);
        assertThat(call("/admin", BOB).statusCode()).isEqualTo(403);
    }

    @Test
    @DisplayName("no certificate is a 401")
    void anonymous() throws Exception {
        assertThat(call("/whoami", null).statusCode()).isEqualTo(401);
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @EnableWebFluxSecurity
    @Import(Api.class)
    static class App {

        @Bean(destroyMethod = "close")
        TestIdentitySource spiffeIdentitySource() {
            return new TestIdentitySource(PKI, "spiffe://example.org/ns/demo/sa/server");
        }

        @Bean
        SecurityWebFilterChain security(ServerHttpSecurity http) {
            return http
                    .x509(spiffeX509(id -> id.getPath().startsWith("/ns/ops/")
                            ? List.of(new SimpleGrantedAuthority("ROLE_WORKLOAD"), new SimpleGrantedAuthority("ROLE_OPS"))
                            : List.of(new SimpleGrantedAuthority("ROLE_WORKLOAD"))))
                    .authorizeExchange(exchanges -> exchanges
                            .pathMatchers("/admin").hasRole("OPS")
                            .anyExchange().authenticated())
                    .build();
        }
    }

    @RestController
    static class Api {

        @GetMapping({ "/whoami", "/admin" })
        Mono<String> whoami(Mono<Authentication> authentication) {
            return authentication.map(SecurityTestClient::describe);
        }
    }
}
