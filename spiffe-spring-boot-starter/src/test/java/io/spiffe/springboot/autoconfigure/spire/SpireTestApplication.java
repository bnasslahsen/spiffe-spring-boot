package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.web.SpiffePeer;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * An application whose identity comes from the SPIRE agent of {@link SpireEnvironment}.
 *
 * @author bnasslahsen
 */
@SpringBootConfiguration
@EnableAutoConfiguration
public class SpireTestApplication {

    // Points the starter at the agent's socket and picks this application's SVID by its hint.
    static void workloadApi(DynamicPropertyRegistry registry, String hint) {
        registry.add("spiffe.workload-api.socket", () -> SpireEnvironment.get().socketUri());
        registry.add("spiffe.workload-api.svid-hint", () -> hint);
        registry.add("spiffe.workload-api.init-timeout", () -> "60s");
        registry.add("spiffe.workload-api.max-backoff", () -> "2s");
    }

    @RestController
    static class HelloController {

        @GetMapping("/hello")
        String hello(@SpiffePeer SpiffeId caller) {
            return caller.toString();
        }
    }

    @RestController
    static class ApiController {

        @GetMapping("/api/whoami")
        String whoami(@AuthenticationPrincipal Jwt jwt) {
            return jwt.getSubject();
        }
    }
}
