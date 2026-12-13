package io.spiffe.springboot.autoconfigure.diagnostics;

import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.BeanCreationException;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.boot.ssl.NoSuchSslBundleException;
import org.springframework.core.io.support.SpringFactoriesLoader;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests what a failed startup tells the operator.
 *
 * @author bnasslahsen
 */
class SpiffeFailureAnalyzersTest {

    @Test
    @DisplayName("an init timeout, wrapped in bean creation errors, is explained with what to check")
    void identity() {
        SpiffeIdentityException cause = new SpiffeIdentityException("no X.509 SVID from unix:/run/agent.sock within PT30S");

        FailureAnalysis analysis = new SpiffeIdentityFailureAnalyzer()
                .analyze(new BeanCreationException("spiffeIdentitySource", "failed", cause));

        assertThat(analysis.getDescription()).contains("could not obtain its SPIFFE identity", "unix:/run/agent.sock");
        assertThat(analysis.getAction()).contains("spiffe.workload-api.socket", "SPIFFE_ENDPOINT_SOCKET",
                "spire-server entry show", "spiffe.workload-api.init-timeout", "spiffe.enabled=false");
    }

    @Test
    @DisplayName("a missing 'spiffe' bundle is traced back to the missing identity source")
    void bundle() {
        FailureAnalysis analysis = new SpiffeSslBundleFailureAnalyzer(new MockEnvironment())
                .analyze(new NoSuchSslBundleException("spiffe", "SSL bundle name 'spiffe' cannot be found"));

        assertThat(analysis.getDescription()).contains("'spiffe'", "no SPIFFE identity source");
        assertThat(analysis.getAction()).contains("spiffe.workload-api.socket", "SPIFFE_ENDPOINT_SOCKET");
    }

    @Test
    @DisplayName("a switched-off starter is named as the cause")
    void switchedOff() {
        NoSuchSslBundleException cause = new NoSuchSslBundleException("spiffe", "SSL bundle name 'spiffe' cannot be found");

        assertThat(new SpiffeSslBundleFailureAnalyzer(new MockEnvironment().withProperty("spiffe.enabled", "false"))
                .analyze(cause).getDescription()).contains("'spiffe.enabled' is false");
        assertThat(new SpiffeSslBundleFailureAnalyzer(new MockEnvironment().withProperty("spiffe.ssl.enabled", "false"))
                .analyze(cause).getDescription()).contains("'spiffe.ssl.enabled' is false");
    }

    @Test
    @DisplayName("a renamed bundle and a bundle under spiffe.ssl.bundles are recognised; any other bundle is left alone")
    void whichBundles() {
        MockEnvironment environment = new MockEnvironment().withProperty("spiffe.ssl.bundle-name", "mesh")
                .withProperty("spiffe.ssl.bundles.billing.allowed-ids", "spiffe://example.org/billing");
        SpiffeSslBundleFailureAnalyzer analyzer = new SpiffeSslBundleFailureAnalyzer(environment);

        assertThat(analyzer.analyze(new NoSuchSslBundleException("mesh", "not found"))).isNotNull();
        assertThat(analyzer.analyze(new NoSuchSslBundleException("billing", "not found"))).isNotNull();
        assertThat(analyzer.analyze(new NoSuchSslBundleException("spiffe", "not found"))).isNull();
        assertThat(analyzer.analyze(new NoSuchSslBundleException("corporate", "not found"))).isNull();
    }

    @Test
    @DisplayName("both analyzers are registered in spring.factories")
    void registered() {
        assertThat(SpringFactoriesLoader.loadFactoryNames(FailureAnalyzer.class, getClass().getClassLoader()))
                .contains(SpiffeIdentityFailureAnalyzer.class.getName(), SpiffeSslBundleFailureAnalyzer.class.getName());
    }
}
