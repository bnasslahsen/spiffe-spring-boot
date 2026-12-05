package io.spiffe.springboot.core;

import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.svid.x509svid.X509Svid;

import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Objects;

/**
 * One immutable X.509 SVID together with the bundles it should be checked against.
 * <p>
 * The record itself is immutable; {@link X509BundleSet} is not, so callers must not modify the bundle set they get from
 * {@link #bundles()}.
 *
 * @param svid       the workload's X.509 SVID: certificate chain and private key
 * @param bundles    the X.509 bundles (own trust domain and federated ones) that peers are verified against
 * @param receivedAt when this snapshot was received from the backend
 *
 * @author bnasslahsen
 */
public record X509Snapshot(X509Svid svid, X509BundleSet bundles, Instant receivedAt) {

    /**
     * Creates a snapshot.
     *
     * @param svid       the workload's X.509 SVID
     * @param bundles    the X.509 bundles peers are verified against
     * @param receivedAt when this snapshot was received
     * @throws NullPointerException if any argument is null
     */
    public X509Snapshot {
        Objects.requireNonNull(svid, "svid");
        Objects.requireNonNull(bundles, "bundles");
        Objects.requireNonNull(receivedAt, "receivedAt");
    }

    /**
     * Returns the leaf certificate of the SVID.
     *
     * @return the SVID's leaf (end-entity) certificate
     */
    public X509Certificate leaf() {
        return this.svid.getLeaf();
    }

    /**
     * Returns when the leaf certificate expires.
     *
     * @return the leaf certificate's {@code notAfter}
     */
    public Instant expiresAt() {
        return leaf().getNotAfter().toInstant();
    }

    /**
     * Returns when the leaf certificate's validity starts, used as its issue time.
     *
     * @return the leaf certificate's {@code notBefore}
     */
    public Instant issuedAt() {
        return leaf().getNotBefore().toInstant();
    }
}
