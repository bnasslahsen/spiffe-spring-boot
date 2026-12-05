package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

import java.nio.file.Files;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Resolves the Workload API address from the Spring Environment, so tests and env vars go through the same path.
 *
 * @author bnasslahsen
 */
final class WorkloadApiAddresses {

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
}
