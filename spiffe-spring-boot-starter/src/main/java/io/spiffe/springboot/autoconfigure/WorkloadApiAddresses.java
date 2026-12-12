package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

import java.nio.file.Files;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Resolves the Workload API address from the Spring Environment, so tests and env vars go through the same path.
 *
 * @author bnasslahsen
 */
final class WorkloadApiAddresses {

    private static final long POLL_MILLIS = 100;

    private WorkloadApiAddresses() {
    }

    static Optional<WorkloadApiAddress> resolve(Environment environment) {
        Binder binder = Binder.get(environment);
        String explicit = binder.bind("spiffe.workload-api.socket", String.class).orElse(null);
        List<String> known = binder.bind("spiffe.workload-api.known-sockets", Bindable.listOf(String.class))
                .orElse(WorkloadApiAddress.KNOWN_SOCKETS);
        String env = environment.getProperty(WorkloadApiAddress.ENDPOINT_SOCKET_ENV);
        Map<String, String> envMap = env != null ? Map.of(WorkloadApiAddress.ENDPOINT_SOCKET_ENV, env) : Map.of();
        return WorkloadApiAddress.resolve(explicit, envMap, known, Files::exists);
    }

    /** Waits for an address to resolve, for a required Workload API whose socket is mounted a moment after startup. */
    static WorkloadApiAddress await(Environment environment, Duration timeout, List<String> knownSockets) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (true) {
            Optional<WorkloadApiAddress> address = resolve(environment);
            if (address.isPresent()) {
                return address.get();
            }
            if (System.nanoTime() >= deadline) {
                throw new SpiffeIdentityException("spiffe.workload-api.required=true, but no Workload API socket"
                        + " appeared within " + timeout + ": set spiffe.workload-api.socket or SPIFFE_ENDPOINT_SOCKET,"
                        + " or mount the agent socket at one of " + knownSockets);
            }
            try {
                Thread.sleep(POLL_MILLIS);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new SpiffeIdentityException("interrupted waiting for the Workload API socket", ex);
            }
        }
    }
}
