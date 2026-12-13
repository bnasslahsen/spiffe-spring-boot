package io.spiffe.springboot.autoconfigure.observe;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import org.springframework.context.ApplicationEvent;

import java.time.Instant;

/**
 * Published when the application's X.509 SVID has been replaced by a new one.
 * <p>
 * An update that only changes trust bundles does not publish it. The first SVID, obtained at startup, is not a
 * rotation and is not published either. Listeners run on the identity source's notification thread, after the new
 * SVID is already in use, so a slow listener delays later notifications but not TLS.
 *
 * <pre>{@code
 * @EventListener
 * void onRotation(SpiffeSvidRotatedEvent event) {
 *     log.info("new SVID for {} expires {}", event.getSpiffeId(), event.getExpiresAt());
 * }
 * }</pre>
 *
 * @author bnasslahsen
 */
public class SpiffeSvidRotatedEvent extends ApplicationEvent {

    private final transient X509Snapshot snapshot;

    /**
     * Creates the event.
     *
     * @param source   the identity source whose SVID rotated
     * @param snapshot the new SVID and bundles
     */
    public SpiffeSvidRotatedEvent(SpiffeIdentitySource source, X509Snapshot snapshot) {
        super(source);
        this.snapshot = snapshot;
    }

    /**
     * Returns the new SVID and bundles.
     *
     * @return the snapshot that became current
     */
    public X509Snapshot getSnapshot() {
        return this.snapshot;
    }

    /**
     * Returns the SPIFFE ID of the new SVID.
     *
     * @return the SPIFFE ID
     */
    public SpiffeId getSpiffeId() {
        return this.snapshot.svid().getSpiffeId();
    }

    /**
     * Returns when the new SVID expires.
     *
     * @return the expiry of the new leaf certificate
     */
    public Instant getExpiresAt() {
        return this.snapshot.expiresAt();
    }
}
