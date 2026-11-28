package io.github.springbootspiffe.core;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Level;
import java.util.logging.Logger;

import io.github.springbootspiffe.core.jwt.JwtSvidCache;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.svid.jwtsvid.JwtSvid;

/**
 * Snapshot holding, first-update latch, listener dispatch and JWT caching shared by every source.
 *
 * @author bnasslahsen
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

	private final JwtSvidCache jwtCache;

	protected AbstractSpiffeIdentitySource(Duration jwtRefreshMargin) {
		this.jwtCache = new JwtSvidCache(this::doFetchJwtSvid, jwtRefreshMargin);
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
	public Optional<JwtBundleSet> jwtBundles() {
		return Optional.ofNullable(this.jwtBundles.get());
	}

	@Override
	public void addListener(SpiffeIdentityListener listener) {
		this.listeners.add(listener);
	}

	/** Fetches a fresh JWT-SVID from the backend; the cache decides when to call it. */
	protected abstract JwtSvid doFetchJwtSvid(String audience, String... extraAudiences);

	protected void publishX509(X509Snapshot update) {
		this.snapshot.set(update);
		this.firstUpdate.countDown();
		this.notifier.execute(() -> this.listeners.forEach(l -> safely(() -> l.onX509Update(update))));
	}

	protected void publishJwtBundles(JwtBundleSet update) {
		this.jwtBundles.set(update);
		this.notifier.execute(() -> this.listeners.forEach(l -> safely(() -> l.onJwtBundlesUpdate(update))));
	}

	/** Blocks until the first SVID arrives, failing startup with a readable message instead of a half-configured app. */
	protected void awaitFirstUpdate(Duration timeout, String where) {
		try {
			if (!this.firstUpdate.await(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
				close();
				throw new SpiffeIdentityException("no X.509 SVID from " + where + " within " + timeout
						+ " — is the agent running, is this workload registered, and is the socket mounted?");
			}
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new SpiffeIdentityException("interrupted waiting for the first X.509 SVID from " + where, ex);
		}
	}

	protected void shutdownNotifier() {
		this.notifier.shutdownNow();
	}

	private static void safely(Runnable action) {
		try {
			action.run();
		}
		catch (RuntimeException ex) {
			log.log(Level.WARNING, "SPIFFE identity listener failed", ex);
		}
	}
}
