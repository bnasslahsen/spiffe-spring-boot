package io.spiffe.springboot.test.internal;

import com.google.protobuf.ByteString;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerInterceptors;
import io.grpc.Status;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.channel.EventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.epoll.Epoll;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollServerDomainSocketChannel;
import io.grpc.netty.shaded.io.netty.channel.nio.NioEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.socket.nio.NioServerDomainSocketChannel;
import io.grpc.netty.shaded.io.netty.channel.unix.DomainSocketAddress;
import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;
import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.grpc.Workload;

import java.io.IOException;
import java.net.UnixDomainSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A scriptable SPIFFE Workload API on a real unix socket that enforces the workload.spiffe.io header like real agents.
 * <p>
 * Not API: it serves this project's own tests and may change in any release.
 */
public final class FakeWorkloadApiServer implements AutoCloseable {

    private static final Metadata.Key<String> SECURITY_HEADER = Metadata.Key.of("workload.spiffe.io",
            Metadata.ASCII_STRING_MARSHALLER);

    private final AtomicReference<Workload.X509SVIDResponse> x509 = new AtomicReference<>();

    private final AtomicReference<Workload.JWTBundlesResponse> jwtBundles = new AtomicReference<>();

    private final List<StreamObserver<Workload.X509SVIDResponse>> x509Watchers = new CopyOnWriteArrayList<>();

    private final List<StreamObserver<Workload.JWTBundlesResponse>> jwtWatchers = new CopyOnWriteArrayList<>();

    private final AtomicInteger jwtSvidRequests = new AtomicInteger();

    private final AtomicInteger missingHeaderRejections = new AtomicInteger();

    private final AtomicReference<JwtMinter> minter = new AtomicReference<>();

    private volatile String jwtSubject;

    private volatile boolean x509Refused;

    /** Guarded by this: read and written by start() and stop() only. */
    private Server server;

    /** The smallest sun_path among the supported platforms, macOS's. */
    private static final int MAX_SOCKET_PATH = 104;

    /** Unix domain sockets need a POSIX file system, so its permissions are always available here. */
    private static final FileAttribute<Set<PosixFilePermission>> OWNER_ONLY = PosixFilePermissions
            .asFileAttribute(PosixFilePermissions.fromString("rwx------"));

    private final Path socket;

    private EventLoopGroup group;

    private FakeWorkloadApiServer(Path socket) {
        this.socket = socket;
    }

    /**
     * Listens on a socket in a new directory, private to the current user, under the JVM's temporary directory.
     *
     * @throws IllegalStateException if the socket path would exceed what a Unix domain socket allows (104 bytes on
     *                               macOS); point {@code java.io.tmpdir} at a shorter path in that case
     */
    public static FakeWorkloadApiServer unixSocket() {
        try {
            Path dir = Files.createTempDirectory("sbs", OWNER_ONLY);
            Path socket = dir.resolve("api.sock");
            if (socket.toString().getBytes(StandardCharsets.UTF_8).length >= MAX_SOCKET_PATH) {
                Files.delete(dir);
                throw new IllegalStateException("the socket path " + socket + " is too long for a Unix domain socket; "
                        + "set java.io.tmpdir to a shorter path");
            }
            FakeWorkloadApiServer fake = new FakeWorkloadApiServer(socket);
            fake.start();
            return fake;
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }

    @SuppressWarnings("deprecation")
    public synchronized void start() {
        var service = ServerInterceptors.intercept(new Service(), requireHeader());
        try {
            if (Epoll.isAvailable()) {
                this.group = new EpollEventLoopGroup(1);
                this.server = NettyServerBuilder.forAddress(new DomainSocketAddress(this.socket.toString()))
                        .channelType(EpollServerDomainSocketChannel.class).bossEventLoopGroup(this.group)
                        .workerEventLoopGroup(this.group).addService(service).build().start();
            } else {
                this.group = new NioEventLoopGroup(1);
                this.server = NettyServerBuilder.forAddress(UnixDomainSocketAddress.of(this.socket))
                        .channelType(NioServerDomainSocketChannel.class).bossEventLoopGroup(this.group)
                        .workerEventLoopGroup(this.group).addService(service).build().start();
            }
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** Drops every open stream and stops listening, as an agent restart would. */
    public synchronized void stop() {
        this.x509Watchers.clear();
        this.jwtWatchers.clear();
        if (this.server != null) {
            this.server.shutdownNow();
            try {
                this.server.awaitTermination(5, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }
        if (this.group != null) {
            this.group.shutdownGracefully(0, 1, TimeUnit.SECONDS).awaitUninterruptibly();
            this.group = null;
        }
        if (this.socket != null) {
            try {
                Files.deleteIfExists(this.socket);
            } catch (IOException ignored) {
                // Best effort.
            }
        }
    }

    public Path socketPath() {
        return this.socket;
    }

    public String address() {
        return "unix://" + this.socket;
    }

    /** Pushes an SVID issued by pki for spiffeId (plus federated bundles) to every watcher, and to later ones. */
    public TestPki.Issued pushX509(TestPki pki, String spiffeId, TestPki... federated) {
        TestPki.Issued issued = pki.issue(spiffeId);
        pushX509(pki, spiffeId, issued, federated);
        return issued;
    }

    public void pushX509(TestPki pki, String spiffeId, TestPki.Issued issued, TestPki... federated) {
        Workload.X509SVIDResponse.Builder response = Workload.X509SVIDResponse.newBuilder()
                .addSvids(Workload.X509SVID.newBuilder().setSpiffeId(spiffeId)
                        .setX509Svid(ByteString.copyFrom(issued.chainDer()))
                        .setX509SvidKey(ByteString.copyFrom(issued.keyPkcs8()))
                        .setBundle(ByteString.copyFrom(pki.caDer())));
        for (TestPki other : federated) {
            response.putFederatedBundles(other.trustDomain().getName(), ByteString.copyFrom(other.caDer()));
        }
        pushX509(response.build());
    }

    /** Refuses X.509 SVIDs as a SPIRE agent does for a workload with no registration entry. */
    public void refuseX509() {
        this.x509Refused = true;
    }

    public void pushX509(Workload.X509SVIDResponse response) {
        this.x509.set(response);
        this.x509Watchers.forEach(w -> w.onNext(response));
    }

    /** Configures JWT-SVID issuance and publishes the minter's JWKS as the JWT bundle. */
    public void jwt(JwtMinter minter, String trustDomain, String subject) {
        this.minter.set(minter);
        this.jwtSubject = subject;
        Workload.JWTBundlesResponse response = Workload.JWTBundlesResponse.newBuilder()
                .putBundles(trustDomain, ByteString.copyFromUtf8(minter.jwksJson())).build();
        this.jwtBundles.set(response);
        this.jwtWatchers.forEach(w -> w.onNext(response));
    }

    public int jwtSvidRequests() {
        return this.jwtSvidRequests.get();
    }

    public int missingHeaderRejections() {
        return this.missingHeaderRejections.get();
    }

    @Override
    public void close() {
        stop();
        if (this.socket != null) {
            try {
                Files.deleteIfExists(this.socket.getParent());
            } catch (IOException ignored) {
                // Best effort.
            }
        }
    }

    private ServerInterceptor requireHeader() {
        return new ServerInterceptor() {
            @Override
            public <Q, S> ServerCall.Listener<Q> interceptCall(ServerCall<Q, S> call, Metadata headers,
                    ServerCallHandler<Q, S> next) {
                if (!"true".equals(headers.get(SECURITY_HEADER))) {
                    FakeWorkloadApiServer.this.missingHeaderRejections.incrementAndGet();
                    call.close(Status.INVALID_ARGUMENT.withDescription("security header missing from request"),
                            new Metadata());
                    return new ServerCall.Listener<>() {
                    };
                }
                return next.startCall(call, headers);
            }
        };
    }

    private final class Service extends SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase {

        @Override
        public void fetchX509SVID(Workload.X509SVIDRequest request,
                StreamObserver<Workload.X509SVIDResponse> observer) {
            if (x509Refused) {
                observer.onError(Status.PERMISSION_DENIED.withDescription("no identity issued").asRuntimeException());
                return;
            }
            watch(observer, x509Watchers, x509.get());
        }

        @Override
        public void fetchJWTBundles(Workload.JWTBundlesRequest request,
                StreamObserver<Workload.JWTBundlesResponse> observer) {
            watch(observer, jwtWatchers, jwtBundles.get());
        }

        @Override
        public void fetchJWTSVID(Workload.JWTSVIDRequest request, StreamObserver<Workload.JWTSVIDResponse> observer) {
            jwtSvidRequests.incrementAndGet();
            JwtMinter current = minter.get();
            if (current == null) {
                observer.onError(Status.PERMISSION_DENIED.withDescription("no identity issued").asRuntimeException());
                return;
            }
            // Like an agent, a request that names a SPIFFE ID gets a JWT-SVID for that ID, others the default one.
            String subject = request.getSpiffeId().isEmpty() ? jwtSubject : request.getSpiffeId();
            String token = current.mint(subject, request.getAudienceList(), Duration.ofMinutes(5));
            observer.onNext(Workload.JWTSVIDResponse.newBuilder()
                    .addSvids(Workload.JWTSVID.newBuilder().setSpiffeId(subject).setSvid(token)).build());
            observer.onCompleted();
        }

        private <T> void watch(StreamObserver<T> observer, List<StreamObserver<T>> watchers, T current) {
            watchers.add(observer);
            if (observer instanceof ServerCallStreamObserver<T> serverObserver) {
                serverObserver.setOnCancelHandler(() -> watchers.remove(observer));
            }
            if (current != null) {
                observer.onNext(current);
            }
        }
    }

}
