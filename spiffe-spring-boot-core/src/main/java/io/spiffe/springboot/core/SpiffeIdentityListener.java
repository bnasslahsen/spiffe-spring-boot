package io.spiffe.springboot.core;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;

/**
 * Notified when the identity rotates.
 * <p>
 * With {@link AbstractSpiffeIdentitySource}, callbacks run on a dedicated notification thread, never on the transport
 * thread, one at a time and in publication order; a {@link RuntimeException} thrown by a callback is logged and
 * ignored. A listener is only told about updates published after it was registered.
 *
 * @author bnasslahsen
 */
public interface SpiffeIdentityListener {

    /**
     * Called after a new X.509 SVID and its bundles have become current.
     *
     * @param snapshot the new snapshot, which {@link SpiffeIdentitySource#snapshot()} already returns
     */
    void onX509Update(X509Snapshot snapshot);

    /**
     * Called after a new JWT bundle set has become current.
     * <p>
     * Does nothing by default.
     *
     * @param bundles the new JWT bundle set, which {@link SpiffeIdentitySource#jwtBundles()} already returns
     */
    default void onJwtBundlesUpdate(JwtBundleSet bundles) {
    }
}
