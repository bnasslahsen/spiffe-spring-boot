package io.spiffe.springboot.core;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.jwt.JwtSvidCache;
import io.spiffe.svid.jwtsvid.JwtSvid;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Snapshot holding, first-update latch, listener dispatch and JWT caching shared by every source.
 * <p>
 * Subclasses push updates through {@link #publishX509(X509Snapshot)} and {@link #publishJwtBundles(JwtBundleSet)}, and
 * implement {@link #doFetchJwtSvid(String, String...)}. The latest values are held in atomic references, so reads are
 * lock-free and thread-safe.
 * <p>
 * Listeners are notified asynchronously, one notification at a time and in publication order, on a single daemon thread
 * named {@code spiffe-identity-notifier}. A {@link RuntimeException} thrown by a listener is logged and does not
 * prevent the other listeners from being notified. Listeners are not told about updates published before they were
 * registered.
 * <p>
 * JWT-SVIDs are cached per audience set by a {@link JwtSvidCache}.
 */
public abstract class AbstractSpiffeIdentitySource implements SpiffeIdentitySource {

    private static final Logger log = Logger.getLogger(AbstractSpiffeIdentitySource.class.getName());

    private final AtomicReference<X509Snapshot> snapshot = new AtomicReference<>();

    private final AtomicReference<JwtBundleSet> jwtBundles = new AtomicReference<>();

    private final CountDownLatch firstUpdate = new CountDownLatch(1);

    private final List<SpiffeIdentityListener> listeners = new CopyOnWriteArrayList<>();

    private final ExecutorService notifier = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "spiffe-identity-notifier");
        t.setDaemon(true);
        return t;
    });

    // Two renewal threads at most, which exit when idle; a renewal is only queued for a still-usable JWT-SVID.
    private final ThreadPoolExecutor jwtRefresher = jwtRefresher();

    private final JwtSvidCache jwtCache;

    /**
     * Creates the shared state and a JWT-SVID cache of {@link JwtSvidCache#DEFAULT_MAX_ENTRIES} entries.
     *
     * @param jwtRefreshMargin how long before expiry a cached JWT-SVID is renewed (it is also renewed at half-life);
     *                         see {@link JwtSvidCache}
     * @throws NullPointerException if {@code jwtRefreshMargin} is null
     */
    protected AbstractSpiffeIdentitySource(Duration jwtRefreshMargin) {
        this(jwtRefreshMargin, JwtSvidCache.DEFAULT_MAX_ENTRIES);
    }

    /**
     * Creates the shared state and the JWT-SVID cache.
     * <p>
     * The cache renews JWT-SVIDs that are past half-life ahead of time, on daemon threads named
     * {@code spiffe-jwt-svid-refresh}.
     *
     * @param jwtRefreshMargin how long before expiry a cached JWT-SVID is renewed (it is also renewed at half-life);
     *                         see {@link JwtSvidCache}
     * @param jwtCacheSize     the number of audience sets the cache keeps
     * @throws NullPointerException     if {@code jwtRefreshMargin} is null
     * @throws IllegalArgumentException if {@code jwtCacheSize} is less than 1
     */
    protected AbstractSpiffeIdentitySource(Duration jwtRefreshMargin, int jwtCacheSize) {
        this.jwtCache = new JwtSvidCache(this::timedFetchJwtSvid, jwtRefreshMargin, Clock.systemUTC(), jwtCacheSize,
                this.jwtRefresher);
    }

    @Override
    public X509Snapshot snapshot() {
        X509Snapshot current = this.snapshot.get();
        if (current == null) {
            throw new SpiffeIdentityException("no X.509 SVID has been received yet from the " + sourceType() + " source");
        }
        return current;
    }

    @Override
    public JwtSvid fetchJwtSvid(String audience, String... extraAudiences) {
        return this.jwtCache.get(audience, extraAudiences);
    }

    @Override
    public Optional<JwtSvid> cachedJwtSvid(String audience, String... extraAudiences) {
        return this.jwtCache.peek(audience, extraAudiences);
    }

    @Override
    public Optional<JwtBundleSet> jwtBundles() {
        return Optional.ofNullable(this.jwtBundles.get());
    }

    @Override
    public void addListener(SpiffeIdentityListener listener) {
        this.listeners.add(listener);
    }

    /**
     * Fetches a fresh JWT-SVID from the backend; the cache decides when to call it.
     * <p>
     * Implementations should not cache: this method is only called by {@link #fetchJwtSvid(String, String...)} when no
     * fresh JWT-SVID is cached for the audience set. Exceptions propagate to the caller of
     * {@link #fetchJwtSvid(String, String...)} and nothing is cached.
     *
     * @param audience       the first audience; never null or blank when called by the cache
     * @param extraAudiences further audiences, possibly null or empty
     * @return the newly issued JWT-SVID; must not be null and must carry an expiry
     */
    protected abstract JwtSvid doFetchJwtSvid(String audience, String... extraAudiences);

    /**
     * Makes {@code update} the current snapshot, releases {@link #awaitFirstUpdate(Duration, String)} on the first
     * call, and notifies the listeners asynchronously.
     * <p>
     * The snapshot is replaced before the listeners run, so {@link #snapshot()} already returns {@code update} when
     * they are called. The argument is not checked for null.
     *
     * @param update the new X.509 snapshot
     * @throws java.util.concurrent.RejectedExecutionException if {@link #shutdownNotifier()} has already been called;
     *                                                         the snapshot is replaced nevertheless
     */
    protected void publishX509(X509Snapshot update) {
        this.snapshot.set(update);
        this.firstUpdate.countDown();
        this.notifier.execute(() -> this.listeners.forEach(l -> safely(() -> l.onX509Update(update))));
    }

    /**
     * Makes {@code update} the current JWT bundle set and notifies the listeners asynchronously.
     * <p>
     * The bundle set is replaced before the listeners run, so {@link #jwtBundles()} already returns {@code update} when
     * they are called. The argument is not checked for null.
     *
     * @param update the new JWT bundle set
     * @throws java.util.concurrent.RejectedExecutionException if {@link #shutdownNotifier()} has already been called;
     *                                                         the bundle set is replaced nevertheless
     */
    protected void publishJwtBundles(JwtBundleSet update) {
        this.jwtBundles.set(update);
        this.notifier.execute(() -> this.listeners.forEach(l -> safely(() -> l.onJwtBundlesUpdate(update))));
    }

    /**
     * Blocks until the first SVID arrives, failing startup with a readable message instead of a half-configured app.
     * <p>
     * Returns immediately if {@link #publishX509(X509Snapshot)} has already been called. On timeout the source is
     * closed with {@link #close()} before the exception is thrown. On interruption the thread's interrupt status is
     * restored and the exception is thrown, but the source is not closed.
     *
     * @param timeout how long to wait for the first X.509 SVID
     * @param where   a human-readable description of the backend, used in the error message
     * @throws SpiffeIdentityException if no X.509 SVID arrives within {@code timeout}, or if the thread is interrupted
     *                                 while waiting
     */
    protected void awaitFirstUpdate(Duration timeout, String where) {
        try {
            if (!this.firstUpdate.await(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                String reason = firstUpdateFailure();
                close();
                throw new SpiffeIdentityException("no X.509 SVID from " + where + " within " + timeout
                        + (reason != null ? " (" + reason + ")" : "")
                        + " — is the agent running, is this workload registered, and is the socket mounted?");
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new SpiffeIdentityException("interrupted waiting for the first X.509 SVID from " + where, ex);
        }
    }

    /**
     * Says why the backend has not sent an X.509 SVID, for the error message of
     * {@link #awaitFirstUpdate(Duration, String)}. Called once, on timeout, before the source is closed.
     * <p>
     * Returns {@code null} by default.
     *
     * @return the reason, or {@code null} if it is not known
     */
    protected String firstUpdateFailure() {
        return null;
    }

    /**
     * Tells the listeners, asynchronously, about an error this source recovers from on its own.
     *
     * @param error what went wrong
     */
    protected void publishError(Throwable error) {
        notifyListeners(l -> l.onSourceError(error));
    }

    private JwtSvid timedFetchJwtSvid(String audience, String... extraAudiences) {
        long start = System.nanoTime();
        try {
            JwtSvid svid = doFetchJwtSvid(audience, extraAudiences);
            notifyJwtSvidFetch(start, null);
            return svid;
        } catch (RuntimeException ex) {
            notifyJwtSvidFetch(start, ex);
            throw ex;
        }
    }

    private void notifyJwtSvidFetch(long start, Throwable failure) {
        Duration elapsed = Duration.ofNanos(System.nanoTime() - start);
        notifyListeners(l -> l.onJwtSvidFetch(elapsed, failure));
    }

    private void notifyListeners(Consumer<SpiffeIdentityListener> notification) {
        if (this.listeners.isEmpty()) {
            return;
        }
        try {
            this.notifier.execute(() -> this.listeners.forEach(l -> safely(() -> notification.accept(l))));
        } catch (RejectedExecutionException ex) {
            // The source is closed; nobody is left to tell.
        }
    }

    /**
     * Stops the listener notification thread, interrupting a running listener and dropping pending notifications.
     * <p>
     * Meant to be called from {@link #close()}. Afterwards {@link #publishX509(X509Snapshot)} and
     * {@link #publishJwtBundles(JwtBundleSet)} throw {@link java.util.concurrent.RejectedExecutionException}.
     */
    protected void shutdownNotifier() {
        this.notifier.shutdownNow();
        this.jwtRefresher.shutdownNow();
    }

    private static void safely(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException ex) {
            log.log(Level.WARNING, "SPIFFE identity listener failed", ex);
        }
    }

    private static ThreadPoolExecutor jwtRefresher() {
        ThreadPoolExecutor executor = new ThreadPoolExecutor(2, 2, 60, TimeUnit.SECONDS, new LinkedBlockingQueue<>(),
                r -> {
                    Thread t = new Thread(r, "spiffe-jwt-svid-refresh");
                    t.setDaemon(true);
                    return t;
                });
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }
}
