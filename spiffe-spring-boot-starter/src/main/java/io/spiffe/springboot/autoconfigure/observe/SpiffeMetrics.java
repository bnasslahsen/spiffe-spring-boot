package io.spiffe.springboot.autoconfigure.observe;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.MeterBinder;
import io.spiffe.springboot.core.SpiffeIdentityListener;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.observe.SpiffeSvidRotatedEvent;
import io.spiffe.springboot.web.SpiffePeerDenial;
import io.spiffe.springboot.web.SpiffePeerDenialListener;
import org.springframework.context.ApplicationListener;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The SPIFFE Micrometer meters (listed in the docs' Observability section); no tag carries a SPIFFE ID or a path.
 *
 * @author bnasslahsen
 */
final class SpiffeMetrics implements MeterBinder, SpiffeIdentityListener, SpiffePeerDenialListener,
        ApplicationListener<SpiffeSvidRotatedEvent> {

    /** Gauge: seconds until the X.509 SVID expires. */
    static final String SVID_REMAINING = "spiffe.x509.svid.remaining";

    /** Counter: X.509 SVID rotations. */
    static final String SVID_ROTATIONS = "spiffe.x509.svid.rotations";

    /** Counter: errors the identity source recovered from. */
    static final String SOURCE_ERRORS = "spiffe.source.errors";

    /** Timer: JWT-SVID requests to the backend. */
    static final String JWT_SVID_FETCH = "spiffe.jwt.svid.fetch";

    /** Counter: requests refused by the peer filter. */
    static final String PEER_DENIED = "spiffe.peer.denied";

    private final SpiffeIdentitySource source;

    private final Clock clock;

    private final List<MeterRegistry> registries = new CopyOnWriteArrayList<>();

    private final AtomicBoolean listening = new AtomicBoolean();

    SpiffeMetrics(SpiffeIdentitySource source) {
        this(source, Clock.systemUTC());
    }

    SpiffeMetrics(SpiffeIdentitySource source, Clock clock) {
        this.source = source;
        this.clock = clock;
    }

    @Override
    public void bindTo(MeterRegistry registry) {
        Gauge.builder(SVID_REMAINING, this, SpiffeMetrics::remainingSeconds).baseUnit("seconds")
                .description("Time until the current X.509 SVID expires").register(registry);
        // Registered up front so they read 0 rather than being absent until the first event.
        registry.counter(SVID_ROTATIONS);
        registry.counter(SOURCE_ERRORS);
        this.registries.add(registry);
        if (this.listening.compareAndSet(false, true)) {
            this.source.addListener(this);
        }
    }

    private double remainingSeconds() {
        try {
            return Duration.between(this.clock.instant(), this.source.snapshot().expiresAt()).toMillis() / 1000.0;
        } catch (SpiffeIdentityException ex) {
            return Double.NaN;
        }
    }

    @Override
    public void onApplicationEvent(SpiffeSvidRotatedEvent event) {
        this.registries.forEach(registry -> registry.counter(SVID_ROTATIONS).increment());
    }

    @Override
    public void onX509Update(X509Snapshot snapshot) {
        // Rotations are counted from SpiffeSvidRotatedEvent, which leaves out bundle-only updates.
    }

    @Override
    public void onSourceError(Throwable error) {
        this.registries.forEach(registry -> registry.counter(SOURCE_ERRORS).increment());
    }

    @Override
    public void onJwtSvidFetch(Duration elapsed, Throwable failure) {
        String outcome = failure == null ? "success" : "failure";
        this.registries.forEach(registry -> registry.timer(JWT_SVID_FETCH, "outcome", outcome).record(elapsed));
    }

    @Override
    public void onDenied(SpiffePeerDenial denial) {
        String status = Integer.toString(denial.status());
        String mode = denial.enforced() ? "enforce" : "audit";
        this.registries.forEach(registry -> registry.counter(PEER_DENIED, "status", status, "mode", mode).increment());
    }
}
