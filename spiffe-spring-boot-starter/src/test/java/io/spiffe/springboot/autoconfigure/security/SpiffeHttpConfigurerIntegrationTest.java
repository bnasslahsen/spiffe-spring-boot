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
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.http.HttpResponse;

import static io.spiffe.springboot.autoconfigure.security.SpiffeAuthorizationManagers.hasSpiffeId;
import static io.spiffe.springboot.autoconfigure.security.SpiffeHttpConfigurer.spiffe;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * An application that already logs users in with HTTP basic adds {@code http.with(spiffe(), withDefaults())}: workloads
 * are authenticated by their SVID, users as before, on the same filter chain.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = SpiffeHttpConfigurerIntegrationTest.App.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=servlet", "server.ssl.bundle=spiffe", "server.ssl.client-auth=want" })
class SpiffeHttpConfigurerIntegrationTest {

    static final TestPki PKI = TestPki.forTrustDomain("example.org");

    static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    static final String CAROL = "spiffe://example.org/ns/ops/sa/carol";

    @LocalServerPort
    int port;

    @Autowired
    TestIdentitySource server;

    final TestIdentitySource bob = new TestIdentitySource(PKI, BOB);

    final TestIdentitySource carol = new TestIdentitySource(PKI, CAROL);

    private HttpResponse<String> call(String path, TestIdentitySource workload, String basic) throws Exception {
        return SecurityTestClient.call("https://localhost:" + this.port + path, this.server, workload, basic);
    }

    @Test
    @DisplayName("a workload is authenticated by its SVID: the name is its SPIFFE ID and it gets ROLE_WORKLOAD")
    void workload() throws Exception {
        HttpResponse<String> response = call("/whoami", this.bob, null);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(BOB + " [ROLE_WORKLOAD]");
    }

    @Test
    @DisplayName("hasSpiffeId rules and @spiffeAuthz expressions decide per workload")
    void rules() throws Exception {
        assertThat(call("/admin", this.carol, null).statusCode()).isEqualTo(200);
        assertThat(call("/admin", this.bob, null).statusCode()).isEqualTo(403);
        assertThat(call("/method", this.bob, null).statusCode()).isEqualTo(200);
        assertThat(call("/method", this.carol, null).statusCode()).isEqualTo(403);
    }

    @Test
    @DisplayName("the existing user login is untouched: a user without a certificate still signs in with HTTP basic")
    void userLoginStillWorks() throws Exception {
        HttpResponse<String> response = call("/whoami", null, "alice:secret");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("alice [ROLE_USER]");
        assertThat(call("/users", null, "alice:secret").statusCode()).isEqualTo(200);
        assertThat(call("/whoami", null, "alice:wrong").statusCode()).isEqualTo(401);
    }

    @Test
    @DisplayName("users and workloads do not get each other's access")
    void separation() throws Exception {
        assertThat(call("/users", this.bob, null).statusCode()).as("a workload is not a USER").isEqualTo(403);
        assertThat(call("/admin", null, "alice:secret").statusCode()).as("a user has no SPIFFE ID").isEqualTo(403);
        assertThat(call("/method", null, "alice:secret").statusCode()).isEqualTo(403);
    }

    @Test
    @DisplayName("no certificate and no credentials is a 401")
    void anonymous() throws Exception {
        assertThat(call("/whoami", null, null).statusCode()).isEqualTo(401);
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @EnableMethodSecurity
    @Import(Api.class)
    static class App {

        @Bean(destroyMethod = "close")
        TestIdentitySource spiffeIdentitySource() {
            return new TestIdentitySource(PKI, "spiffe://example.org/ns/demo/sa/server");
        }

        // What the application had before: its users, and HTTP basic.
        @Bean
        UserDetailsService users() {
            return new InMemoryUserDetailsManager(User.withUsername("alice").password("{noop}secret").roles("USER").build());
        }

        @Bean
        SecurityFilterChain security(HttpSecurity http) throws Exception {
            return http
                    .with(spiffe(), Customizer.withDefaults())
                    .httpBasic(Customizer.withDefaults())
                    .authorizeHttpRequests(requests -> requests
                            .requestMatchers("/admin").access(hasSpiffeId("spiffe://example.org/ns/ops/*"))
                            .requestMatchers("/users").hasRole("USER")
                            .anyRequest().authenticated())
                    .build();
        }
    }

    @RestController
    static class Api {

        @GetMapping({ "/whoami", "/admin", "/users" })
        String whoami(Authentication authentication) {
            return SecurityTestClient.describe(authentication);
        }

        @GetMapping("/method")
        @PreAuthorize("@spiffeAuthz.hasId(authentication, 'spiffe://example.org/ns/demo/sa/bob')")
        String method() {
            return "ok";
        }
    }
}
