package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.actuate.SpiffeHealthIndicator;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import io.spiffe.springboot.core.workloadapi.WorkloadApiIdentitySource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The starter's identity, bundles and health from a real SPIRE agent, and what the agent refuses to issue.
 *
 * @author bnasslahsen
 */
@EnabledOnOs(OS.LINUX)
@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest(classes = SpireTestApplication.class, properties = "spring.main.web-application-type=none")
class SpireIdentityIT {

    @Autowired
    SpiffeIdentitySource identity;

    @Autowired
    SpiffeHealthIndicator health;

    @DynamicPropertySource
    static void workloadApi(DynamicPropertyRegistry registry) {
        SpireTestApplication.workloadApi(registry, SpireEnvironment.SERVER);
    }

    @Test
    @DisplayName("the auto-configured identity is the SVID with the configured hint, from the Workload API")
    void identityFromTheAgent() {
        assertThat(this.identity).isInstanceOf(WorkloadApiIdentitySource.class);
        assertThat(this.identity.spiffeId()).hasToString(SpireEnvironment.SERVER_ID);
        assertThat(this.identity.jwtBundles()).isPresent();
    }

    @Test
    @DisplayName("the X.509 bundle for example.org holds the SPIRE server's authorities")
    void bundleFromTheServer() throws Exception {
        Set<X509Certificate> authorities = this.identity.x509Bundles()
                .getBundleForTrustDomain(TrustDomain.parse("example.org")).getX509Authorities();
        assertThat(authorities).containsAll(certificates(SpireEnvironment.get().bundlePem()));
    }

    @Test
    @DisplayName("the spiffe health indicator is UP")
    void healthUp() {
        assertThat(this.health.health(true).getStatus()).isEqualTo(Status.UP);
    }

    @Test
    @DisplayName("an entry for another Unix user is never issued to this process, so the agent really attests it")
    void otherUsersEntryIsNotIssued() {
        WorkloadApiIdentitySource.Options options = new WorkloadApiIdentitySource.Options(Duration.ofSeconds(15),
                Duration.ofMinutes(1), Duration.ofSeconds(10), SpireEnvironment.OTHER_USER, Duration.ofSeconds(2));
        WorkloadApiAddress address = WorkloadApiAddress.parse(SpireEnvironment.get().socketUri());
        assertThatThrownBy(() -> WorkloadApiIdentitySource.connect(address, options).close())
                .isInstanceOf(RuntimeException.class);
    }

    private static Set<X509Certificate> certificates(String pem) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII))).stream()
                .map(X509Certificate.class::cast).collect(Collectors.toSet());
    }
}
