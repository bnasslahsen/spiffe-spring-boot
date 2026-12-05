package io.spiffe.springboot.core.workloadapi;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;

/**
 * Where the Workload API listens: a unix socket path or a tcp host:port, resolved from config, SPIFFE_ENDPOINT_SOCKET,
 * or well-known agent paths.
 * <p>
 * Use {@link #parse(String)} or {@link #resolve(String)} to obtain a validated address; the canonical constructor does
 * not validate its arguments.
 *
 * @param kind   whether {@code target} is a unix domain socket or a TCP endpoint
 * @param target the absolute socket path for {@link Kind#UNIX}, or {@code host:port} for {@link Kind#TCP}
 *
 * @author bnasslahsen
 */
public record WorkloadApiAddress(Kind kind, String target) {

    private static final String UNIX_SCHEME = "unix://";

    private static final String TCP_SCHEME = "tcp://";

    /** Environment variable that holds the Workload API address, as defined by the SPIFFE Workload Endpoint spec. */
    public static final String ENDPOINT_SOCKET_ENV = "SPIFFE_ENDPOINT_SOCKET";

    /** Default socket locations of SPIRE (plain, CSI driver) and IDIRA SWA (Kubernetes, VM), in probe order. */
    public static final List<String> KNOWN_SOCKETS = List.of(
            "/tmp/spire-agent/public/api.sock",
            "/run/spire/sockets/agent.sock",
            "/run/spire/agent-sockets/api.sock",
            "/spiffe-workload-api/spire-agent.sock",
            "/tmp/swa-agent/public/api.sock",
            "/run/swa-agent/api.sock");

    /** Transport used to reach the Workload API. */
    public enum Kind {
        /** A unix domain socket, identified by its absolute path. */
        UNIX,
        /** A plaintext TCP connection to {@code host:port}. */
        TCP
    }

    /**
     * Accepts unix:///path, unix:/path, a bare /path, or tcp://host:port.
     * <p>
     * Surrounding whitespace is trimmed. Unix forms must yield an absolute path; the socket's existence is not checked.
     * For {@code tcp://}, the host must not contain {@code :} or {@code /} (so IPv6 literals are rejected) and the port
     * must be a sequence of digits; its range is not checked.
     *
     * @param value the address to parse
     * @return the parsed address
     * @throws IllegalArgumentException if {@code value} is null, blank, or not in one of the accepted forms
     */
    public static WorkloadApiAddress parse(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Workload API address is empty");
        }
        String v = value.trim();
        if (v.startsWith(UNIX_SCHEME)) {
            return unix(v.substring(UNIX_SCHEME.length()));
        }
        if (v.startsWith("unix:")) {
            return unix(v.substring("unix:".length()));
        }
        if (v.startsWith("/")) {
            return unix(v);
        }
        if (v.startsWith(TCP_SCHEME)) {
            String hostPort = v.substring(TCP_SCHEME.length());
            if (!hostPort.matches("[^/:]+:\\d+")) {
                throw new IllegalArgumentException("tcp Workload API address must be tcp://host:port — got " + value);
            }
            return new WorkloadApiAddress(Kind.TCP, hostPort);
        }
        throw new IllegalArgumentException("unsupported Workload API address \"" + value
                + "\": use unix:///path/to/api.sock or tcp://host:port");
    }

    private static WorkloadApiAddress unix(String path) {
        if (!path.startsWith("/")) {
            throw new IllegalArgumentException("unix Workload API socket path must be absolute — got " + path);
        }
        return new WorkloadApiAddress(Kind.UNIX, path);
    }

    /**
     * Explicit value first, then the env var, then the first well-known socket that exists.
     * <p>
     * A non-blank explicit or environment value that does not parse makes this method throw; it does not fall back to
     * the next source. Well-known sockets are probed in the order of {@code knownSockets}.
     *
     * @param explicit     the configured address; null or blank to skip it
     * @param env          the environment to read {@link #ENDPOINT_SOCKET_ENV} from
     * @param knownSockets the socket paths to probe, in order; each must be absolute
     * @param exists       tells whether a socket path exists
     * @return the resolved address, or an empty {@link Optional} if no source yields one
     * @throws IllegalArgumentException if the explicit value, the environment value, or a matching well-known path is
     *                                  not a valid address
     */
    public static Optional<WorkloadApiAddress> resolve(String explicit, Map<String, String> env, List<String> knownSockets,
            Predicate<Path> exists) {
        if (explicit != null && !explicit.isBlank()) {
            return Optional.of(parse(explicit));
        }
        String fromEnv = env.get(ENDPOINT_SOCKET_ENV);
        if (fromEnv != null && !fromEnv.isBlank()) {
            return Optional.of(parse(fromEnv));
        }
        for (String candidate : knownSockets) {
            if (exists.test(Path.of(candidate))) {
                return Optional.of(unix(candidate));
            }
        }
        return Optional.empty();
    }

    /**
     * Resolves the address from the given explicit value, the process environment, and the existing
     * {@link #KNOWN_SOCKETS}; see {@link #resolve(String, Map, List, Predicate)}.
     *
     * @param explicit the configured address; null or blank to skip it
     * @return the resolved address, or an empty {@link Optional} if no source yields one
     * @throws IllegalArgumentException if the explicit or environment value is not a valid address
     */
    public static Optional<WorkloadApiAddress> resolve(String explicit) {
        return resolve(explicit, System.getenv(), KNOWN_SOCKETS, Files::exists);
    }

    /**
     * Tells whether this address is a unix domain socket.
     *
     * @return {@code true} if {@link #kind()} is {@link Kind#UNIX}
     */
    public boolean isUnix() {
        return this.kind == Kind.UNIX;
    }

    @Override
    public String toString() {
        return (isUnix() ? UNIX_SCHEME : TCP_SCHEME) + this.target;
    }
}
