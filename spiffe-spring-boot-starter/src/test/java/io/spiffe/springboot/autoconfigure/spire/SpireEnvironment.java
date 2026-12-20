package io.spiffe.springboot.autoconfigure.spire;

import com.github.dockerjava.api.model.AccessMode;
import com.github.dockerjava.api.model.Bind;
import com.github.dockerjava.api.model.Volume;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.output.Slf4jLogConsumer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

import java.io.File;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

import static org.awaitility.Awaitility.await;

/**
 * A SPIRE server and agent in containers, started once per JVM, and the test application run next to the agent.
 * <p>
 * The application runs in a stock JRE container from this JVM's own classpath (no image is built), as its own Unix
 * user, and reads the agent's socket from a Docker volume: the agent attests it as it would any workload. Only TCP
 * ports cross into Docker, so the tests run the same way on Linux and macOS, from the IDE or from Maven.
 */
final class SpireEnvironment {

    private static final Logger LOGGER = LoggerFactory.getLogger(SpireEnvironment.class);

    static final String SPIRE_VERSION = "1.16.0";

    static final String SERVER_ID = "spiffe://example.org/it/server";

    static final String CLIENT_ID = "spiffe://example.org/it/client";

    static final String INTRUDER_ID = "spiffe://example.org/it/intruder";

    static final String ROTATING_ID = "spiffe://example.org/it/rotating";

    static final String OTHER_USER_ID = "spiffe://example.org/it/other-user";

    static final Workload SERVER = new Workload(SERVER_ID, "server", 2001);

    static final Workload CLIENT = new Workload(CLIENT_ID, "client", 2002);

    static final Workload INTRUDER = new Workload(INTRUDER_ID, "intruder", 2003);

    static final Workload ROTATING = new Workload(ROTATING_ID, "rotating", 2004);

    static final Workload OTHER_USER = new Workload(OTHER_USER_ID, "other-user", 2005);

    // Short enough that the agent rotates the SVID within the tests (at about half of it), long enough to use it.
    static final int ROTATING_TTL_SECONDS = 30;

    static final TrustDomain TRUST_DOMAIN = TrustDomain.parse("example.org");

    private static final String SERVER_BIN = "/opt/spire/bin/spire-server";

    private static final String AGENT_BIN = "/opt/spire/bin/spire-agent";

    private static final String SOCKETS = "/run/spire/sockets";

    private static final String AGENT_SOCKET = SOCKETS + "/agent.sock";

    private static final String JRE_IMAGE = "eclipse-temurin:17-jre";

    private static final String EXCLUDE = "spring.autoconfigure.exclude=";

    private static final String STARTED = "Started SpireTestApplication";

    private static final String FAILED = "APPLICATION FAILED TO START";

    // Servlet apps run on Tomcat, reactive ones on Netty; if Boot renames one of these, a bean clash names the new class.
    private static final List<String> OTHER_SERVERS = List.of(
            "org.springframework.boot.tomcat.autoconfigure.reactive.TomcatReactiveWebServerAutoConfiguration",
            "org.springframework.boot.tomcat.autoconfigure.actuate.web.server.TomcatReactiveManagementContextAutoConfiguration",
            "org.springframework.boot.jetty.autoconfigure.servlet.JettyServletWebServerAutoConfiguration",
            "org.springframework.boot.jetty.autoconfigure.reactive.JettyReactiveWebServerAutoConfiguration",
            "org.springframework.boot.jetty.autoconfigure.actuate.web.server.JettyServletManagementContextAutoConfiguration",
            "org.springframework.boot.jetty.autoconfigure.actuate.web.server.JettyReactiveManagementContextAutoConfiguration");

    private static SpireEnvironment instance;

    private final Network network = Network.newNetwork();

    private final String socketVolume = "spire-it-sockets-" + UUID.randomUUID();

    private final GenericContainer<?> server;

    private final GenericContainer<?> agent;

    private final String bundlePem;

    private final List<Bind> classpathBinds = new ArrayList<>();

    private final String classpath;

    private SpireEnvironment() throws Exception {
        this.server = new GenericContainer<>(DockerImageName.parse("ghcr.io/spiffe/spire-server:" + SPIRE_VERSION))
                .withNetwork(this.network)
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
        register(SERVER, null);
        register(CLIENT, null);
        register(INTRUDER, null);
        register(ROTATING, ROTATING_TTL_SECONDS);
        // No application ever runs as this Unix user, so the agent must never issue this entry.
        register(OTHER_USER, null);

        // A Docker volume, not a host directory: a Unix socket works between containers on every platform.
        DockerClientFactory.instance().client().createVolumeCmd().withName(this.socketVolume)
                .withLabels(Map.of("org.testcontainers", "true", "org.testcontainers.sessionId",
                        DockerClientFactory.SESSION_ID))
                .exec();
        this.agent = new GenericContainer<>(DockerImageName.parse("ghcr.io/spiffe/spire-agent:" + SPIRE_VERSION))
                .withNetwork(this.network)
                .withCopyToContainer(MountableFile.forClasspathResource("spire/agent.conf"),
                        "/tmp/spire-agent/agent.conf")
                .withCopyToContainer(Transferable.of(this.bundlePem), "/tmp/spire-agent/bootstrap.pem")
                // Root and the host's PID namespace, so the unix attestor can look up the applications' processes.
                .withCreateContainerCmdModifier(cmd -> {
                    cmd.withEntrypoint(AGENT_BIN).withUser("0:0");
                    cmd.getHostConfig().withPidMode("host")
                            .withBinds(new Bind(this.socketVolume, new Volume(SOCKETS)));
                })
                .withCommand("run", "-config", "/tmp/spire-agent/agent.conf", "-joinToken", token);
        this.agent.start();
        awaitAgent();

        List<String> entries = new ArrayList<>();
        for (Path entry : classpath()) {
            String target = "/cp/" + entries.size() + (Files.isDirectory(entry) ? "" : ".jar");
            this.classpathBinds.add(new Bind(entry.toString(), new Volume(target), AccessMode.ro));
            entries.add(target);
        }
        this.classpath = String.join(":", entries);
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

    String bundlePem() {
        return this.bundlePem;
    }

    X509Bundle bundle() {
        try {
            return X509Bundle.parse(TRUST_DOMAIN, this.bundlePem.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            throw new IllegalStateException("could not parse the SPIRE server's bundle", ex);
        }
    }

    /**
     * Starts the test application as the workload's Unix user, with its SVID picked by the workload's hint.
     */
    SpireApp startApp(Workload workload, String... properties) {
        GenericContainer<?> container = app(workload, properties);
        String log = startUntilOutcome(container);
        if (log.contains(FAILED)) {
            container.stop();
            throw new IllegalStateException("the application did not start as " + workload + ":\n" + log);
        }
        return new SpireApp(container);
    }

    /**
     * Starts the test application as the given Unix user and returns its log once its startup has failed.
     */
    String startFailingApp(Workload workload, int uid, String... properties) {
        Workload asOtherUser = new Workload(workload.spiffeId(), workload.hint(), uid);
        GenericContainer<?> container = app(asOtherUser, properties);
        try {
            return startUntilOutcome(container);
        } finally {
            container.stop();
        }
    }

    // Returns the log as soon as the application has either started or failed to start.
    private static String startUntilOutcome(GenericContainer<?> container) {
        container.waitingFor(Wait.forLogMessage(".*(" + STARTED + "|" + FAILED + ").*", 1)
                .withStartupTimeout(Duration.ofMinutes(2)));
        container.start();
        return container.getLogs();
    }

    /** An X.509-SVID for the SPIFFE ID, minted by the SPIRE server, as a caller's identity in this JVM. */
    synchronized SpireMintedIdentity mint(String spiffeId) {
        try {
            run(this.server, SERVER_BIN, "x509", "mint", "-spiffeID", spiffeId, "-write", "/tmp");
            X509Svid svid = X509Svid.parse(read("/tmp/svid.pem"), read("/tmp/key.pem"));
            return new SpireMintedIdentity(svid, X509BundleSet.of(List.of(bundle())));
        } catch (Exception ex) {
            throw new IllegalStateException("could not mint an X.509-SVID for " + spiffeId, ex);
        }
    }

    /** A JWT-SVID for the SPIFFE ID and audience, minted by the SPIRE server. */
    String mintJwt(String spiffeId, String audience) {
        try {
            return run(this.server, SERVER_BIN, "jwt", "mint", "-spiffeID", spiffeId, "-audience", audience).trim();
        } catch (Exception ex) {
            throw new IllegalStateException("could not mint a JWT-SVID for " + spiffeId, ex);
        }
    }

    // Stops and starts the same container: the agent keeps its data and serves the socket again.
    void stopAgent() {
        DockerClientFactory.instance().client().stopContainerCmd(this.agent.getContainerId()).exec();
    }

    void startAgent() {
        DockerClientFactory.instance().client().startContainerCmd(this.agent.getContainerId()).exec();
        awaitAgent();
    }

    private GenericContainer<?> app(Workload workload, String... properties) {
        // A repeated argument is joined with a comma by Spring, so test properties replace the defaults.
        Map<String, String> args = new LinkedHashMap<>();
        args.put("server.port", String.valueOf(SpireApp.PORT));
        args.put("management.server.port", String.valueOf(SpireApp.MANAGEMENT_PORT));
        args.put("management.server.ssl.enabled", "false");
        args.put("management.endpoints.web.exposure.include", "health,spire");
        args.put("management.endpoint.health.show-components", "always");
        args.put("spiffe.workload-api.socket", "unix://" + AGENT_SOCKET);
        args.put("spiffe.workload-api.svid-hint", workload.hint());
        args.put("spiffe.workload-api.init-timeout", "20s");
        args.put("spiffe.workload-api.max-backoff", "2s");
        Set<String> excludes = new LinkedHashSet<>(OTHER_SERVERS);
        for (String property : properties) {
            if (property.startsWith(EXCLUDE)) {
                excludes.addAll(List.of(property.substring(EXCLUDE.length()).split(",")));
            } else {
                int equals = property.indexOf('=');
                args.put(property.substring(0, equals), property.substring(equals + 1));
            }
        }
        args.put(EXCLUDE.substring(0, EXCLUDE.length() - 1), String.join(",", excludes));
        List<String> command = new ArrayList<>(List.of("java", "-cp", this.classpath,
                SpireTestApplication.class.getName()));
        args.forEach((key, value) -> command.add("--" + key + "=" + value));
        List<Bind> binds = new ArrayList<>(this.classpathBinds);
        binds.add(new Bind(this.socketVolume, new Volume(SOCKETS), AccessMode.ro));
        return new GenericContainer<>(DockerImageName.parse(JRE_IMAGE))
                .withNetwork(this.network)
                .withExposedPorts(SpireApp.PORT, SpireApp.MANAGEMENT_PORT)
                .withCreateContainerCmdModifier(cmd -> {
                    cmd.withUser(workload.uid() + ":" + workload.uid());
                    cmd.getHostConfig().withBinds(binds);
                })
                .withLogConsumer(new Slf4jLogConsumer(LoggerFactory.getLogger("spire.app." + workload.hint())))
                .withCommand(command.toArray(String[]::new));
    }

    private void awaitAgent() {
        await().atMost(Duration.ofSeconds(60)).pollInterval(Duration.ofSeconds(1)).until(() -> this.agent
                .execInContainer(AGENT_BIN, "healthcheck", "-socketPath", AGENT_SOCKET).getExitCode() == 0);
    }

    private void register(Workload workload, Integer ttlSeconds) throws Exception {
        List<String> command = new ArrayList<>(List.of(SERVER_BIN, "entry", "create", "-parentID",
                "spiffe://example.org/agent", "-spiffeID", workload.spiffeId(), "-selector",
                "unix:uid:" + workload.uid(), "-hint", workload.hint()));
        if (ttlSeconds != null) {
            command.addAll(List.of("-x509SVIDTTL", ttlSeconds.toString()));
        }
        run(this.server, command.toArray(String[]::new));
    }

    private byte[] read(String file) throws Exception {
        return this.server.copyFileFromContainer(file, in -> in.readAllBytes());
    }

    private static String run(GenericContainer<?> container, String... command) throws Exception {
        ExecResult result = container.execInContainer(command);
        if (result.getExitCode() != 0) {
            throw new IllegalStateException(String.join(" ", command) + " failed: " + result.getStderr()
                    + result.getStdout());
        }
        return result.getStdout();
    }

    // This JVM's classpath as Maven or the IDE launched it; a manifest-only jar (shortened command line) is expanded.
    // Only entries under the user's home: the IDE's own launcher jars are not needed, and Docker Desktop does not
    // share their directories.
    private static List<Path> classpath() throws Exception {
        Path home = Path.of(System.getProperty("user.home")).toRealPath();
        List<Path> entries = new ArrayList<>();
        for (String element : System.getProperty("java.class.path").split(File.pathSeparator)) {
            Path path = Path.of(element).toAbsolutePath();
            if (!Files.exists(path)) {
                continue;
            }
            List<Path> expanded = manifestClassPath(path);
            entries.addAll(expanded.isEmpty() ? List.of(path) : expanded);
        }
        List<Path> shared = new ArrayList<>();
        List<Path> dropped = new ArrayList<>();
        for (Path entry : entries) {
            if (Files.exists(entry)) {
                (entry.toRealPath().startsWith(home) ? shared : dropped).add(entry.toRealPath());
            }
        }
        if (!dropped.isEmpty()) {
            LOGGER.warn("Not mounted in the test application (outside {}); a ClassNotFoundException there means one "
                    + "of these was needed: {}", home, dropped);
        }
        return shared;
    }

    private static List<Path> manifestClassPath(Path path) throws Exception {
        if (!Files.isRegularFile(path)) {
            return List.of();
        }
        try (JarFile jar = new JarFile(path.toFile())) {
            Manifest manifest = jar.getManifest();
            String inner = (manifest != null) ? manifest.getMainAttributes().getValue("Class-Path") : null;
            if (inner == null || jar.stream().anyMatch(e -> e.getName().endsWith(".class"))) {
                return List.of();
            }
            List<Path> entries = new ArrayList<>();
            for (String url : inner.trim().split("\\s+")) {
                URI uri = url.contains(":") ? URI.create(url) : path.getParent().toUri().resolve(url);
                entries.add(Path.of(uri));
            }
            return entries;
        }
    }

    /**
     * A workload registered with the SPIRE server: its SPIFFE ID, its hint and the Unix user it runs as.
     */
    record Workload(String spiffeId, String hint, int uid) {
    }
}
