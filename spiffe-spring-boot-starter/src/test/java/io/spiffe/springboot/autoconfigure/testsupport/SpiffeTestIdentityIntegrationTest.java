package io.spiffe.springboot.autoconfigure.testsupport;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.autoconfigure.it.MtlsTestApplication;
import io.spiffe.springboot.autoconfigure.web.SpiffePeer;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What an application's own test looks like with {@code spiffe-spring-boot-test}: no agent, no identity bean, one
 * property. The server runs on the {@code spiffe} bundle exactly as in production.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = SpiffeTestIdentityIntegrationTest.App.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spiffe.test.identity=spiffe://example.org/orders", "spring.main.web-application-type=servlet",
                "server.ssl.bundle=spiffe", "server.ssl.client-auth=need",
                "spiffe.mtls.server.allowed-ids=spiffe://example.org/billing", MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class SpiffeTestIdentityIntegrationTest {

    @LocalServerPort
    int port;

    @Autowired
    TestPki pki;

    @Test
    @DisplayName("a caller issued by the injected TestPki is served over mTLS and seen by @SpiffePeer")
    void allowedCaller() throws Exception {
        MtlsClientAccess billing = new MtlsClientAccess(new TestIdentitySource(this.pki, "spiffe://example.org/billing"));

        MtlsClientAccess.Result result = billing.get("https://localhost:" + this.port + "/whoami");

        assertThat(result.status()).isEqualTo(200);
        assertThat(result.body()).isEqualTo("spiffe://example.org/billing");
        assertThat(io.spiffe.springboot.core.tls.SpiffeCertificates.requireSpiffeId(result.serverCertificate()))
                .hasToString("spiffe://example.org/orders");
    }

    @Test
    @DisplayName("a caller that is not on the allow-list gets the same 403 as in production")
    void refusedCaller() throws Exception {
        MtlsClientAccess mallory = new MtlsClientAccess(new TestIdentitySource(this.pki, "spiffe://example.org/mallory"));

        assertThat(mallory.get("https://localhost:" + this.port + "/whoami").status()).isEqualTo(403);
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @Import(WhoAmI.class)
    static class App {
    }

    @RestController
    static class WhoAmI {

        @GetMapping("/whoami")
        String whoami(@SpiffePeer SpiffeId caller) {
            return caller.toString();
        }
    }
}
