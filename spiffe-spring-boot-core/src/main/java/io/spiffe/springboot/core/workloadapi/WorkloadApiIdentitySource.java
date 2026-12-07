package io.spiffe.springboot.core.workloadapi;

import io.grpc.Context;
import io.grpc.Status;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.springboot.core.AbstractSpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.DefaultWorkloadApiClient;
import io.spiffe.workloadapi.Watcher;
import io.spiffe.workloadapi.WorkloadApiClient;
import io.spiffe.workloadapi.X509Context;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Identity source that watches a SPIFFE Workload API (such as a SPIRE agent) through java-spiffe's
 * {@link WorkloadApiClient}.
 * <p>
 * The client keeps two server-streaming calls open, one for X.509 SVIDs and one for JWT bundles, and reopens a stream
 * that fails with a delay that starts at 500&nbsp;ms and doubles up to {@link Options#maxBackoff()}; the delay goes
 * back to 500&nbsp;ms after each update. When java-spiffe gives a watch up (for example after a {@code CANCELLED}
 * status, which it does not retry), this source starts a new one with the same backoff; only {@code UNIMPLEMENTED}
 * stops a watch for good. The transport is the starter's {@code grpc-netty-shaded} channel provider, which java-spiffe
 * finds through {@link java.util.ServiceLoader}.
 * <p>
 * An update that cannot be used (for example a certificate that does not parse, mismatched SPIFFE IDs, or no SVID
 * matching {@link Options#svidHint()}) is logged and ignored, so the previous identity stays in use. JWT-SVIDs are
 * fetched on demand, each call bounded by {@link Options#jwtFetchTimeout()}, and cached.
 *
 * @author bnasslahsen
 */
public final class WorkloadApiIdentitySource extends AbstractSpiffeIdentitySource {

    private static final Logger log = Logger.getLogger(WorkloadApiIdentitySource.class.getName());

    private static final Duration INITIAL_BACKOFF = Duration.ofMillis(500);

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

    private final WorkloadApiClient client;

    private final Options options;

    private final String description;

    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "spiffe-workload-api-scheduler");
        t.setDaemon(true);
        return t;
    });

    private volatile boolean closed;

    /**
     * Connects to the given address and blocks until the first SVID arrives or initTimeout elapses.
     * <p>
     * The java-spiffe client is created here and owned by the returned source; it is closed if construction fails.
     *
     * @param address the Workload API endpoint
     * @param options the tunables
     * @return a source holding the workload's first X.509 SVID
     * @throws SpiffeIdentityException if java-spiffe rejects the address, if no X.509 SVID arrives within
     *                                 {@link Options#initTimeout()}, or if the thread is interrupted while waiting
     */
    public static WorkloadApiIdentitySource connect(WorkloadApiAddress address, Options options) {
        WorkloadApiClient client;
        try {
            client = DefaultWorkloadApiClient.newClient(DefaultWorkloadApiClient.ClientOptions.builder()
                    .spiffeSocketPath(address.toString())
                    .exponentialBackoffPolicy(new ExponentialBackoffPolicy(INITIAL_BACKOFF, options.maxBackoff(),
                            ExponentialBackoffPolicy.UNLIMITED_RETRIES, 2))
                    .build());
        } catch (SocketEndpointAddressException ex) {
            throw new SpiffeIdentityException("invalid Workload API address " + address + ": " + ex.getMessage(), ex);
        }
        try {
            return new WorkloadApiIdentitySource(client, options, address.toString());
        } catch (RuntimeException ex) {
            closeQuietly(client);
            throw ex;
        }
    }

    /**
     * For callers (and tests) that build their own java-spiffe client; closing this source closes the client.
     * <p>
     * Starts both watches and blocks until the first X.509 SVID arrives or {@link Options#initTimeout()} elapses. On
     * timeout the source is closed, including {@code client}, before the exception is thrown.
     *
     * @param client      the java-spiffe Workload API client, owned by this source from now on
     * @param options     the tunables
     * @param description a human-readable description of the endpoint, for logs and error messages
     * @throws NullPointerException    if {@code client} or {@code options} is null
     * @throws SpiffeIdentityException if no X.509 SVID arrives within {@link Options#initTimeout()}, or if the thread
     *                                 is interrupted while waiting
     */
    public WorkloadApiIdentitySource(WorkloadApiClient client, Options options, String description) {
        super(options.jwtRefreshMargin());
        this.client = Objects.requireNonNull(client, "client");
        this.options = options;
        this.description = description;
        watchX509(INITIAL_BACKOFF);
        watchJwtBundles(INITIAL_BACKOFF);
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
        // java-spiffe sets no deadline of its own; the gRPC context's deadline reaches its blocking call.
        try (Context.CancellableContext context = Context.current()
                .withDeadlineAfter(this.options.jwtFetchTimeout().toMillis(), TimeUnit.MILLISECONDS, this.scheduler)) {
            return context.call(() -> this.client.fetchJwtSvid(audience, extraAudiences));
        } catch (Exception ex) {
            throw new SpiffeIdentityException("Workload API refused a JWT-SVID for " + audience + ": " + rootMessage(ex), ex);
        }
    }

    private X509Snapshot toSnapshot(X509Context context) {
        String hint = this.options.svidHint();
        X509Svid svid = (hint == null || hint.isBlank()) ? context.getDefaultSvid()
                : context.getX509Svids().stream()
                        .filter(s -> hint.equals(s.getHint()))
                        .findFirst()
                        .orElseThrow(() -> new SpiffeIdentityException("no X.509 SVID with hint \"" + hint + "\""));
        return new X509Snapshot(svid, context.getX509BundleSet(), Instant.now());
    }

    private void watchX509(Duration backoff) {
        if (!this.closed) {
            this.client.watchX509Context(watcher("X.509 SVID", context -> publishX509(toSnapshot(context)), backoff,
                    this::watchX509));
        }
    }

    private void watchJwtBundles(Duration backoff) {
        if (!this.closed) {
            this.client.watchJwtBundles(watcher("JWT bundles", (JwtBundleSet bundles) -> publishJwtBundles(bundles),
                    backoff, this::watchJwtBundles));
        }
    }

    private <T> Watcher<T> watcher(String what, Consumer<T> onUpdate, Duration backoff, Consumer<Duration> restart) {
        return new Watcher<>() {
            private volatile boolean receivedAny;

            @Override
            public void onUpdate(T update) {
                this.receivedAny = true;
                try {
                    onUpdate.accept(update);
                } catch (RuntimeException ex) {
                    log.log(Level.WARNING, ex, () -> "ignoring an unusable " + what + " update from the Workload API");
                }
            }

            @Override
            public void onError(Throwable error) {
                if (WorkloadApiIdentitySource.this.closed) {
                    return;
                }
                log.log(Level.WARNING, () -> "Workload API " + what + " watch: " + rootMessage(error));
                // java-spiffe reports a watch it gave up with a "Cancelling ..." error; other errors leave it running.
                boolean givenUp = String.valueOf(error.getMessage()).startsWith("Cancelling");
                if (givenUp && Status.fromThrowable(error).getCode() != Status.Code.UNIMPLEMENTED) {
                    Duration next = this.receivedAny ? INITIAL_BACKOFF : nextBackoff(backoff);
                    log.info(() -> "restarting the Workload API " + what + " watch in " + next);
                    schedule(() -> restart.accept(next), next);
                }
            }
        };
    }

    private Duration nextBackoff(Duration current) {
        Duration doubled = current.multipliedBy(2);
        return doubled.compareTo(this.options.maxBackoff()) > 0 ? this.options.maxBackoff() : doubled;
    }

    private void schedule(Runnable task, Duration delay) {
        try {
            this.scheduler.schedule(() -> {
                try {
                    task.run();
                } catch (RuntimeException ex) {
                    log.log(Level.FINE, "could not restart a Workload API watch", ex);
                }
            }, delay.toMillis(), TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException ignored) {
            // Closed concurrently.
        }
    }

    @Override
    public void close() {
        if (this.closed) {
            return;
        }
        this.closed = true;
        shutdownNotifier();
        closeQuietly(this.client);
        this.scheduler.shutdownNow();
    }

    private static void closeQuietly(WorkloadApiClient client) {
        try {
            client.close();
        } catch (Exception ex) {
            log.log(Level.FINE, "error closing the Workload API client", ex);
        }
    }

    private static String rootMessage(Throwable error) {
        Throwable root = error;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        return root == error ? String.valueOf(error.getMessage()) : error.getMessage() + " (" + root + ")";
    }
}
