package io.spiffe.springboot.autoconfigure.diagnostics;

import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.ssl.NoSuchSslBundleException;
import org.springframework.core.env.Environment;

import java.util.Map;

/**
 * Explains a startup that failed because something asked for a SPIFFE SSL bundle that was never registered.
 * <p>
 * The bundles are only registered when the application has a SPIFFE identity source. Without one,
 * {@code server.ssl.bundle=spiffe} fails with "SSL bundle name 'spiffe' cannot be found", which says nothing about
 * the cause. Bundles that are not SPIFFE ones are left to other analyzers.
 *
 * @author bnasslahsen
 */
class SpiffeSslBundleFailureAnalyzer extends AbstractFailureAnalyzer<NoSuchSslBundleException> {

    private final Environment environment;

    SpiffeSslBundleFailureAnalyzer(Environment environment) {
        this.environment = environment;
    }

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, NoSuchSslBundleException cause) {
        String name = cause.getBundleName();
        if (!isSpiffeBundle(name)) {
            return null;
        }
        String description = "The SSL bundle '" + name + "' is provided by the SPIFFE starter, but it was not registered. ";
        if (isOff("spiffe.enabled")) {
            return new FailureAnalysis(description + "'spiffe.enabled' is false.",
                    "Set 'spiffe.enabled=true', or stop using the '" + name + "' bundle in this profile.", cause);
        }
        if (isOff("spiffe.ssl.enabled")) {
            return new FailureAnalysis(description + "'spiffe.ssl.enabled' is false.",
                    "Set 'spiffe.ssl.enabled=true', or stop using the '" + name + "' bundle in this profile.", cause);
        }
        return new FailureAnalysis(description
                + "The application has no SPIFFE identity source, most likely because no Workload API socket was found.",
                """
                        Check that a SPIRE agent (or another SPIFFE Workload API) is running and that its socket is \
                        mounted in this container or host.
                        Point the application at it with 'spiffe.workload-api.socket' or the SPIFFE_ENDPOINT_SOCKET \
                        environment variable; without either, only the paths in 'spiffe.workload-api.known-sockets' \
                        are tried.
                        Run with '--debug' to see in the condition report why SpiffeWorkloadApiAutoConfiguration did \
                        not match.""",
                cause);
    }

    private boolean isOff(String property) {
        return Boolean.FALSE.equals(this.environment.getProperty(property, Boolean.class));
    }

    private boolean isSpiffeBundle(String name) {
        if (name.equals(this.environment.getProperty("spiffe.ssl.bundle-name", "spiffe"))) {
            return true;
        }
        return Binder.get(this.environment)
                .bind("spiffe.ssl.bundles", Bindable.mapOf(String.class, Object.class))
                .map(Map::keySet).orElse(java.util.Set.of()).contains(name);
    }
}
