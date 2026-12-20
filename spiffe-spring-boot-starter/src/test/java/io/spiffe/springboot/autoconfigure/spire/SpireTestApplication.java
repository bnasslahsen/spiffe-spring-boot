package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.web.SpiffePeer;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.stream.Collectors;

/**
 * The application the SPIRE integration tests run in a container next to the agent of {@link SpireEnvironment}.
 */
@SpringBootConfiguration
@EnableAutoConfiguration
public class SpireTestApplication {

    public static void main(String[] args) {
        SpringApplication.run(SpireTestApplication.class, args);
    }

    @Bean
    SpireEndpoint spireEndpoint(SpiffeIdentitySource identity) {
        return new SpireEndpoint(identity);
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

    /**
     * Reports the application's SPIFFE state to the tests, which run outside its container.
     */
    @Endpoint(id = "spire")
    public static class SpireEndpoint {

        private final SpiffeIdentitySource identity;

        SpireEndpoint(SpiffeIdentitySource identity) {
            this.identity = identity;
        }

        /** {@code id}, {@code source}, {@code serial} (hex), {@code bundle} (PEM) or {@code jwt-bundles}. */
        @ReadOperation(produces = "text/plain")
        public String state(@Selector String item) throws Exception {
            return switch (item) {
                case "id" -> this.identity.spiffeId().toString();
                case "source" -> this.identity.sourceType();
                case "serial" -> this.identity.getX509Svid().getLeaf().getSerialNumber().toString(16);
                case "bundle" -> this.identity.x509Bundles().getBundleForTrustDomain(SpireEnvironment.TRUST_DOMAIN)
                        .getX509Authorities().stream().map(SpireEndpoint::pem).collect(Collectors.joining());
                case "jwt-bundles" -> String.valueOf(this.identity.jwtBundles().isPresent());
                default -> throw new IllegalArgumentException("unknown item " + item);
            };
        }

        /** A JWT-SVID for the audience, fetched from the agent through the application's identity source. */
        @ReadOperation(produces = "text/plain")
        public String jwt(@Selector String kind, @Selector String audience) {
            if (!"jwt".equals(kind)) {
                throw new IllegalArgumentException("unknown item " + kind);
            }
            return this.identity.fetchJwtSvid(audience).getToken();
        }

        private static String pem(X509Certificate certificate) {
            try {
                return "-----BEGIN CERTIFICATE-----\n"
                        + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(certificate.getEncoded())
                        + "\n-----END CERTIFICATE-----\n";
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        }
    }
}
