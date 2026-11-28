package io.github.springbootspiffe.core.workloadapi;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;

/**
 * Where the Workload API listens: a unix socket path or a tcp host:port, resolved from config, SPIFFE_ENDPOINT_SOCKET, or well-known agent paths.
 *
 * @author bnasslahsen
 */
public record WorkloadApiAddress(Kind kind, String target) {

	public static final String ENDPOINT_SOCKET_ENV = "SPIFFE_ENDPOINT_SOCKET";

	/** Default socket locations of SPIRE (plain, CSI driver) and IDIRA SWA (Kubernetes, VM), in probe order. */
	public static final List<String> KNOWN_SOCKETS = List.of(
			"/tmp/spire-agent/public/api.sock",
			"/run/spire/sockets/agent.sock",
			"/run/spire/agent-sockets/api.sock",
			"/spiffe-workload-api/spire-agent.sock",
			"/tmp/swa-agent/public/api.sock",
			"/run/swa-agent/api.sock");

	public enum Kind {
		UNIX, TCP
	}

	/** Accepts unix:///path, unix:/path, a bare /path, or tcp://host:port. */
	public static WorkloadApiAddress parse(String value) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException("Workload API address is empty");
		}
		String v = value.trim();
		if (v.startsWith("unix://")) {
			return unix(v.substring("unix://".length()));
		}
		if (v.startsWith("unix:")) {
			return unix(v.substring("unix:".length()));
		}
		if (v.startsWith("/")) {
			return unix(v);
		}
		if (v.startsWith("tcp://")) {
			String hostPort = v.substring("tcp://".length());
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

	/** Explicit value first, then the env var, then the first well-known socket that exists. */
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

	public static Optional<WorkloadApiAddress> resolve(String explicit) {
		return resolve(explicit, System.getenv(), KNOWN_SOCKETS, Files::exists);
	}

	public boolean isUnix() {
		return this.kind == Kind.UNIX;
	}

	@Override
	public String toString() {
		return (isUnix() ? "unix://" : "tcp://") + this.target;
	}
}
