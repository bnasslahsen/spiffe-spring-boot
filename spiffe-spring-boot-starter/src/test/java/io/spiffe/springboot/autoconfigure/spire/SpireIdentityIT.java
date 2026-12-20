package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.springboot.autoconfigure.it.MtlsTestApplication;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.io.ByteArrayInputStream;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * The starter's identity, bundles and health from a real SPIRE agent, and what the agent refuses to issue.
 */
@Testcontainers(disabledWithoutDocker = true)
class SpireIdentityIT {

    private static SpireApp app;

    @BeforeAll
    static void start() {
        app = SpireEnvironment.get().startApp(SpireEnvironment.SERVER, "spring.main.web-application-type=servlet",
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES);
    }

    @AfterAll
    static void stop() {
        if (app != null) {
            app.close();
        }
    }

    @Test
    @DisplayName("the auto-configured identity is the SVID with the configured hint, from the Workload API")
    void identityFromTheAgent() throws Exception {
        assertThat(app.management("spire/source")).isEqualTo("workload-api");
        assertThat(app.management("spire/id")).isEqualTo(SpireEnvironment.SERVER_ID);
        await().atMost(Duration.ofSeconds(30)).until(() -> app.management("spire/jwt-bundles").equals("true"));
    }

    @Test
    @DisplayName("the X.509 bundle for example.org holds the SPIRE server's authorities")
    void bundleFromTheServer() throws Exception {
        assertThat(certificates(app.management("spire/bundle")))
                .containsAll(certificates(SpireEnvironment.get().bundlePem()));
    }

    @Test
    @DisplayName("the spiffe health indicator is UP")
    void healthUp() throws Exception {
        HttpResponse<String> health = app.get("health/spiffe");
        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.body()).contains("\"UP\"");
    }

    @Test
    @DisplayName("an entry for another Unix user is never issued to this process, so the agent really attests it")
    void otherUsersEntryIsNotIssued() {
        String log = SpireEnvironment.get().startFailingApp(SpireEnvironment.OTHER_USER,
                SpireEnvironment.SERVER.uid(), "spring.main.web-application-type=none",
                "spiffe.workload-api.init-timeout=10s");
        assertThat(log).contains("APPLICATION FAILED TO START").contains("no X.509 SVID with hint \"other-user\"")
                .doesNotContain("Started SpireTestApplication");
    }

    private static Set<X509Certificate> certificates(String pem) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII))).stream()
                .map(X509Certificate.class::cast).collect(Collectors.toSet());
    }
}
