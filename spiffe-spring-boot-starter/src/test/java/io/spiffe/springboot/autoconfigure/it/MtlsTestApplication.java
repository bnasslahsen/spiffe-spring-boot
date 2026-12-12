package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.autoconfigure.web.SpiffePeer;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * A minimal app whose identity is a TestIdentitySource; works on both Tomcat and Reactor Netty.
 *
 * @author bnasslahsen
 */
@SpringBootConfiguration
@EnableAutoConfiguration
public class MtlsTestApplication {

    public static final TestPki PKI = TestPki.forTrustDomain("example.org");

    public static final String SERVER_ID = "spiffe://example.org/ns/demo/sa/server";

    public static final String AUTO_CONFIGURATION_EXCLUDES = "spring.autoconfigure.exclude="
            + "org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration,"
            + "org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration,"
            + "org.springframework.boot.security.autoconfigure.ReactiveUserDetailsServiceAutoConfiguration,"
            + "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration,"
            + "org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterAutoConfiguration,"
            + "org.springframework.boot.security.autoconfigure.web.reactive.ReactiveWebSecurityAutoConfiguration,"
            + "org.springframework.boot.security.autoconfigure.actuate.web.servlet.ManagementWebSecurityAutoConfiguration,"
            + "org.springframework.boot.security.autoconfigure.actuate.web.reactive.ReactiveManagementWebSecurityAutoConfiguration,"
            // Jetty is on the test classpath for JettyMtlsIntegrationTest only, which defines its own server factory.
            + "org.springframework.boot.jetty.autoconfigure.servlet.JettyServletWebServerAutoConfiguration,"
            + "org.springframework.boot.jetty.autoconfigure.reactive.JettyReactiveWebServerAutoConfiguration";

    @Bean(destroyMethod = "close")
    TestIdentitySource spiffeIdentitySource() {
        return new TestIdentitySource(PKI, SERVER_ID);
    }

    @RestController
    static class HelloController {

        @GetMapping("/hello")
        String hello(@SpiffePeer SpiffeId caller) {
            return caller.toString();
        }

        @GetMapping("/actuator-like/ping")
        String ping() {
            return "pong";
        }
    }
}
