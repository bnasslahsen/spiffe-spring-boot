package io.spiffe.springboot.core.workloadapi;

import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.ClientCallStreamObserver;
import io.grpc.stub.ClientResponseObserver;
import io.grpc.stub.MetadataUtils;
import io.spiffe.springboot.core.AbstractSpiffeIdentitySource;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.springboot.core.workloadapi.grpc.Workload;
import io.spiffe.springboot.core.workloadapi.internal.WorkloadApiChannels;
import io.spiffe.springboot.core.workloadapi.internal.WorkloadApiConversions;
import io.spiffe.svid.jwtsvid.JwtSvid;

import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Identity source that watches a SPIFFE Workload API (SPIRE agent, swa-agent) and reconnects with backoff when the
 * stream drops.
 * <p>
 * The source keeps two server-streaming calls open, one for X.509 SVIDs and one for JWT bundles; every call carries the
 * {@code workload.spiffe.io: true} security header. When a stream fails it is reopened after a delay that starts at
 * 500&nbsp;ms and doubles on each consecutive failure up to {@link Options#maxBackoff()}; the delay goes back to
 * 500&nbsp;ms when the failed stream had delivered at least one update. A stream the server completes normally is
 * reopened after 500&nbsp;ms, and a stream answered with {@code UNIMPLEMENTED} is not retried.
 * <p>
 * An update that cannot be used (for example a certificate that does not parse, mismatched SPIFFE IDs, or no SVID
 * matching {@link Options#svidHint()}) is logged and ignored, so the previous identity stays in use. JWT-SVIDs are
 * fetched on demand with a unary call and cached.
 *
 * @author bnasslahsen
 */
public final class WorkloadApiIdentitySource extends AbstractSpiffeIdentitySource {

    private static final Logger log = Logger.getLogger(WorkloadApiIdentitySource.class.getName());

    private static final Metadata.Key<String> SECURITY_HEADER = Metadata.Key.of("workload.spiffe.io",
            Metadata.ASCII_STRING_MARSHALLER);

    /**
     * Tunables; defaults suit a node agent on the same host.
     * <p>
     * Components are not validated; a null duration fails when it is used.
     *
     * @param initTimeout      how long construction waits for the first X.509 SVID
     * @param jwtRefreshMargin renew a cached JWT-SVID when it is this close to expiry (it is also renewed at half-life)
     * @param jwtFetchTimeout  deadline of each JWT-SVID fetch call
     * @param svidHint         hint of the X.509 SVID to use when the workload has several; null or blank selects the
     *                         first one returned by the agent
     * @param maxBackoff       upper bound of the reconnect delay
     */
    public record Options(Duration initTimeout, Duration jwtRefreshMargin, Duration jwtFetchTimeout, String svidHint,
            Duration maxBackoff) {

        /**
         * Returns the default options: 30 s init timeout, 1 min JWT refresh margin, 10 s JWT fetch timeout, no SVID
         * hint, and 30 s maximum backoff.
         *
         * @return the default options
         */
        public static Options defaults() {
            return new Options(Duration.ofSeconds(30), Duration.ofMinutes(1), Duration.ofSeconds(10), null,
                    Duration.ofSeconds(30));
        }
    }

    private final ManagedChannel channel;

    private final AutoCloseable channelOwner;

    private final Options options;

    private final String description;

    private final SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIStub asyncStub;

    private final SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIBlockingStub blockingStub;

    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "spiffe-workload-api-retry");
        t.setDaemon(true);
        return t;
    });

    private final AtomicReference<ClientCallStreamObserver<?>> x509Call = new AtomicReference<>();

    private final AtomicReference<ClientCallStreamObserver<?>> jwtBundlesCall = new AtomicReference<>();

    private volatile boolean closed;

    /**
     * Connects to the given address and blocks until the first SVID arrives or initTimeout elapses.
     * <p>
     * The channel is opened with {@link WorkloadApiChannels#open(WorkloadApiAddress)} and owned by the returned source;
     * it is closed if construction fails.
     *
     * @param address the Workload API endpoint
     * @param options the tunables
     * @return a source holding the workload's first X.509 SVID
     * @throws SpiffeIdentityException if no X.509 SVID arrives within {@link Options#initTimeout()}, or if the thread
     *                                 is interrupted while waiting
     */
    public static WorkloadApiIdentitySource connect(WorkloadApiAddress address, Options options) {
        WorkloadApiChannels.OwnedChannel owned = WorkloadApiChannels.open(address);
        try {
            return new WorkloadApiIdentitySource(owned.channel(), owned, options, address.toString());
        } catch (RuntimeException ex) {
            owned.close();
            throw ex;
        }
    }

    /**
     * For callers (and tests) that build their own channel; closing this source closes channelOwner.
     * <p>
     * Starts both streams and blocks until the first X.509 SVID arrives or {@link Options#initTimeout()} elapses. On
     * timeout the source is closed, including {@code channelOwner}, before the exception is thrown.
     *
     * @param channel      the channel to the Workload API
     * @param channelOwner closed when this source is closed; if null, {@code channel} is shut down instead
     * @param options      the tunables
     * @param description  a human-readable description of the endpoint, for logs and error messages
     * @throws NullPointerException    if {@code channel} or {@code options} is null
     * @throws SpiffeIdentityException if no X.509 SVID arrives within {@link Options#initTimeout()}, or if the thread
     *                                 is interrupted while waiting
     */
    public WorkloadApiIdentitySource(ManagedChannel channel, AutoCloseable channelOwner, Options options,
            String description) {
        super(options.jwtRefreshMargin());
        this.channel = Objects.requireNonNull(channel, "channel");
        this.channelOwner = channelOwner;
        this.options = options;
        this.description = description;
        Metadata headers = new Metadata();
        headers.put(SECURITY_HEADER, "true");
        var headerInterceptor = MetadataUtils.newAttachHeadersInterceptor(headers);
        this.asyncStub = SpiffeWorkloadAPIGrpc.newStub(channel).withInterceptors(headerInterceptor);
        this.blockingStub = SpiffeWorkloadAPIGrpc.newBlockingStub(channel).withInterceptors(headerInterceptor);
        watchX509(Duration.ofMillis(500));
        watchJwtBundles(Duration.ofMillis(500));
        awaitFirstUpdate(options.initTimeout(), "the Workload API at " + description);
        log.info(() -> "SPIFFE identity " + spiffeId() + " obtained from the Workload API at " + description);
    }

    @Override
    public String sourceType() {
        return "workload-api";
    }

    /**
     * Returns the description of the endpoint this source is connected to.
     *
     * @return the description given at construction; for {@link #connect(WorkloadApiAddress, Options)}, the address
     */
    public String description() {
        return this.description;
    }

    @Override
    protected JwtSvid doFetchJwtSvid(String audience, String... extraAudiences) {
        Set<String> audiences = new LinkedHashSet<>();
        audiences.add(audience);
        if (extraAudiences != null) {
            audiences.addAll(List.of(extraAudiences));
        }
        try {
            Workload.JWTSVIDResponse response = this.blockingStub
                    .withDeadlineAfter(this.options.jwtFetchTimeout().toMillis(), TimeUnit.MILLISECONDS)
                    .fetchJWTSVID(Workload.JWTSVIDRequest.newBuilder().addAllAudience(audiences).build());
            return WorkloadApiConversions.toJwtSvid(response, audiences);
        } catch (StatusRuntimeException ex) {
            throw new SpiffeIdentityException("Workload API refused a JWT-SVID for " + audiences + ": " + ex.getStatus(), ex);
        }
    }

    private void watchX509(Duration backoff) {
        stream(this.x509Call, "X.509 SVID", backoff, this::watchX509, observer -> this.asyncStub
                .fetchX509SVID(Workload.X509SVIDRequest.getDefaultInstance(), observer),
                (Workload.X509SVIDResponse r) -> publishX509(WorkloadApiConversions.toSnapshot(r, this.options.svidHint())));
    }

    private void watchJwtBundles(Duration backoff) {
        stream(this.jwtBundlesCall, "JWT bundles", backoff, this::watchJwtBundles, observer -> this.asyncStub
                .fetchJWTBundles(Workload.JWTBundlesRequest.getDefaultInstance(), observer),
                (Workload.JWTBundlesResponse r) -> publishJwtBundles(WorkloadApiConversions.toJwtBundles(r)));
    }

    private <T> void stream(AtomicReference<ClientCallStreamObserver<?>> holder, String what, Duration backoff,
            Consumer<Duration> restart, Consumer<ClientResponseObserver<Object, T>> call, Consumer<T> onUpdate) {
        if (this.closed) {
            return;
        }
        call.accept(new ClientResponseObserver<>() {
            private volatile boolean receivedAny;

            @Override
            public void beforeStart(ClientCallStreamObserver<Object> requestStream) {
                holder.set(requestStream);
            }

            @Override
            public void onNext(T value) {
                this.receivedAny = true;
                try {
                    onUpdate.accept(value);
                } catch (RuntimeException ex) {
                    log.log(Level.WARNING, ex, () -> "ignoring an unusable " + what + " update from the Workload API");
                }
            }

            @Override
            public void onError(Throwable error) {
                Status status = Status.fromThrowable(error);
                if (closed) {
                    return;
                }
                if (status.getCode() == Status.Code.UNIMPLEMENTED) {
                    log.info(() -> "Workload API does not implement the " + what + " stream; not retrying");
                    return;
                }
                Duration next = this.receivedAny ? Duration.ofMillis(500) : backoff;
                boolean routine = status.getCode() == Status.Code.UNAVAILABLE || status.getCode() == Status.Code.CANCELLED;
                log.log(routine ? Level.INFO : Level.WARNING,
                        () -> "Workload API " + what + " stream ended (" + status + "), retrying in " + next);
                schedule(() -> restart.accept(nextBackoff(next)), next);
            }

            @Override
            public void onCompleted() {
                schedule(() -> restart.accept(Duration.ofMillis(500)), Duration.ofMillis(500));
            }
        });
    }

    private Duration nextBackoff(Duration current) {
        Duration doubled = current.multipliedBy(2);
        return doubled.compareTo(this.options.maxBackoff()) > 0 ? this.options.maxBackoff() : doubled;
    }

    private void schedule(Runnable task, Duration delay) {
        if (!this.closed) {
            try {
                this.scheduler.schedule(task, delay.toMillis(), TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.RejectedExecutionException ignored) {
                // Closed concurrently.
            }
        }
    }

    @Override
    public void close() {
        if (this.closed) {
            return;
        }
        this.closed = true;
        cancel(this.x509Call.get());
        cancel(this.jwtBundlesCall.get());
        this.scheduler.shutdownNow();
        shutdownNotifier();
        try {
            if (this.channelOwner != null) {
                this.channelOwner.close();
            } else {
                this.channel.shutdownNow();
            }
        } catch (Exception ex) {
            log.log(Level.FINE, "error closing the Workload API channel", ex);
        }
    }

    private static void cancel(ClientCallStreamObserver<?> call) {
        if (call != null) {
            call.cancel("identity source closed", null);
        }
    }
}
