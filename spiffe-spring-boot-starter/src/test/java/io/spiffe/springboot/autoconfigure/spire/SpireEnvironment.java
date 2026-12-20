package io.spiffe.springboot.autoconfigure.spire;

import com.github.dockerjava.api.model.Bind;
import com.github.dockerjava.api.model.Volume;
import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import io.spiffe.springboot.core.workloadapi.WorkloadApiIdentitySource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.awaitility.Awaitility.await;

/**
 * A SPIRE server and agent in containers, started once per JVM, whose agent attests this JVM by its Unix user.
 *
 * @author bnasslahsen
 */
final class SpireEnvironment {

    static final String SPIRE_VERSION = "1.16.0";

    static final String SERVER_ID = "spiffe://example.org/it/server";

    static final String CLIENT_ID = "spiffe://example.org/it/client";

    static final String INTRUDER_ID = "spiffe://example.org/it/intruder";

    static final String ROTATING_ID = "spiffe://example.org/it/rotating";

    static final String OTHER_USER_ID = "spiffe://example.org/it/other-user";

    static final String SERVER = "server";

    static final String CLIENT = "client";

    static final String INTRUDER = "intruder";

    static final String ROTATING = "rotating";

    static final String OTHER_USER = "other-user";

    // Short enough that the agent rotates the SVID within the tests (at about half of it), long enough to use it.
    static final int ROTATING_TTL_SECONDS = 30;

    private static final String SERVER_BIN = "/opt/spire/bin/spire-server";

    private static final String AGENT_BIN = "/opt/spire/bin/spire-agent";

    private static final String AGENT_SOCKET = "/run/spire/sockets/agent.sock";

    private static SpireEnvironment instance;

    private final GenericContainer<?> server;

    private final GenericContainer<?> agent;

    private final Path socketDir;

    private final String bundlePem;

    // The agent shares the host's PID namespace and puts its socket in a host directory, so it can attest this JVM.
    private SpireEnvironment() throws Exception {
        Network network = Network.newNetwork();
        this.server = new GenericContainer<>(DockerImageName.parse("ghcr.io/spiffe/spire-server:" + SPIRE_VERSION))
                .withNetwork(network)
                .withNetworkAliases("spire-server")
                .withCopyToContainer(MountableFile.forClasspathResource("spire/server.conf"),
                        "/tmp/spire-server/server.conf")
                .withCreateContainerCmdModifier(cmd -> cmd.withEntrypoint(SERVER_BIN))
                .withCommand("run", "-config", "/tmp/spire-server/server.conf");
        this.server.start();
        await().atMost(Duration.ofSeconds(60)).pollInterval(Duration.ofSeconds(1))
                .until(() -> this.server.execInContainer(SERVER_BIN, "healthcheck").getExitCode() == 0);

        this.bundlePem = run(this.server, SERVER_BIN, "bundle", "show");
        String token = run(this.server, SERVER_BIN, "token", "generate", "-spiffeID", "spiffe://example.org/agent")
                .replace("Token:", "").trim();
        long uid = uid();
        register(SERVER_ID, SERVER, uid, null);
        register(CLIENT_ID, CLIENT, uid, null);
        register(INTRUDER_ID, INTRUDER, uid, null);
        register(ROTATING_ID, ROTATING, uid, ROTATING_TTL_SECONDS);
        // Matches another Unix user, so the agent must never issue it to this JVM.
        register(OTHER_USER_ID, OTHER_USER, uid + 1, null);

        this.socketDir = Files.createTempDirectory("spire-sockets");
        Files.setPosixFilePermissions(this.socketDir, PosixFilePermissions.fromString("rwxrwxrwx"));
        this.agent = new GenericContainer<>(DockerImageName.parse("ghcr.io/spiffe/spire-agent:" + SPIRE_VERSION))
                .withNetwork(network)
                .withCopyToContainer(MountableFile.forClasspathResource("spire/agent.conf"),
                        "/tmp/spire-agent/agent.conf")
                .withCopyToContainer(Transferable.of(this.bundlePem), "/tmp/spire-agent/bootstrap.pem")
                // Root, so it can read the host's /proc and write the socket in the shared directory.
                .withCreateContainerCmdModifier(cmd -> {
                    cmd.withEntrypoint(AGENT_BIN).withUser("0:0");
                    cmd.getHostConfig().withPidMode("host")
                            .withBinds(new Bind(this.socketDir.toString(), new Volume("/run/spire/sockets")));
                })
                .withCommand("run", "-config", "/tmp/spire-agent/agent.conf", "-joinToken", token);
        this.agent.start();
        awaitAgent();
    }

    static synchronized SpireEnvironment get() {
        if (instance == null) {
            try {
                instance = new SpireEnvironment();
            } catch (Exception ex) {
                throw new IllegalStateException("could not start SPIRE", ex);
            }
        }
        return instance;
    }

    String socketUri() {
        return "unix://" + this.socketDir.resolve("agent.sock");
    }

    String bundlePem() {
        return this.bundlePem;
    }

    WorkloadApiIdentitySource connect(String hint) {
        return WorkloadApiIdentitySource.connect(WorkloadApiAddress.parse(socketUri()),
                new WorkloadApiIdentitySource.Options(Duration.ofSeconds(60), Duration.ofMinutes(1),
                        Duration.ofSeconds(10), hint, Duration.ofSeconds(2)));
    }

    // Stops and starts the same container: the agent keeps its data and serves the socket again.
    void stopAgent() {
        DockerClientFactory.instance().client().stopContainerCmd(this.agent.getContainerId()).exec();
    }

    void startAgent() {
        DockerClientFactory.instance().client().startContainerCmd(this.agent.getContainerId()).exec();
        awaitAgent();
    }

    private void awaitAgent() {
        await().atMost(Duration.ofSeconds(60)).pollInterval(Duration.ofSeconds(1)).until(() -> this.agent
                .execInContainer(AGENT_BIN, "healthcheck", "-socketPath", AGENT_SOCKET).getExitCode() == 0);
    }

    private void register(String spiffeId, String hint, long uid, Integer ttlSeconds) throws Exception {
        List<String> command = new ArrayList<>(List.of(SERVER_BIN, "entry", "create", "-parentID",
                "spiffe://example.org/agent", "-spiffeID", spiffeId, "-selector", "unix:uid:" + uid, "-hint", hint));
        if (ttlSeconds != null) {
            command.addAll(List.of("-x509SVIDTTL", ttlSeconds.toString()));
        }
        run(this.server, command.toArray(String[]::new));
    }

    private static String run(GenericContainer<?> container, String... command) throws Exception {
        ExecResult result = container.execInContainer(command);
        if (result.getExitCode() != 0) {
            throw new IllegalStateException(String.join(" ", command) + " failed: " + result.getStderr()
                    + result.getStdout());
        }
        return result.getStdout();
    }

    private static long uid() throws IOException {
        return ((Number) Files.getAttribute(Path.of("/proc/self"), "unix:uid")).longValue();
    }
}
