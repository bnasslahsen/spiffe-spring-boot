package io.spiffe.springboot.autoconfigure.observe;

import io.spiffe.springboot.core.SpiffeIdentityListener;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.observe.SpiffeSvidRotatedEvent;
import org.springframework.context.ApplicationEventPublisher;

import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Turns the identity source's X.509 updates into {@link SpiffeSvidRotatedEvent}s, one per new leaf certificate.
 *
 * @author bnasslahsen
 */
final class SpiffeEventPublisher implements SpiffeIdentityListener {

    private final SpiffeIdentitySource source;

    private final ApplicationEventPublisher publisher;

    private final AtomicReference<X509Certificate> leaf = new AtomicReference<>();

    SpiffeEventPublisher(SpiffeIdentitySource source, ApplicationEventPublisher publisher) {
        this.source = source;
        this.publisher = publisher;
        try {
            this.leaf.set(source.snapshot().leaf());
        } catch (SpiffeIdentityException ex) {
            // No SVID yet: the first one to arrive is not a rotation either.
        }
        source.addListener(this);
    }

    @Override
    public void onX509Update(X509Snapshot snapshot) {
        X509Certificate current = snapshot.leaf();
        X509Certificate previous = this.leaf.getAndSet(current);
        if (previous != null && !current.equals(previous)) {
            this.publisher.publishEvent(new SpiffeSvidRotatedEvent(this.source, snapshot));
        }
    }
}
