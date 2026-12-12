package io.spiffe.springboot.core;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.X509Source;

import java.util.Optional;

/**
 * The workload's live SPIFFE identity, as served by a SPIFFE Workload API (such as a SPIRE agent) or any other source.
 * <p>
 * The X.509 material is exposed as an immutable {@link X509Snapshot} that is replaced as a whole on rotation. A caller
 * that needs the SVID and the bundles together should read {@link #snapshot()} once rather than call
 * {@link #x509Svid()} and {@link #x509Bundles()} separately, which may observe two different snapshots.
 * <p>
 * It is also a java-spiffe {@link X509Source}, so it plugs into java-spiffe's TLS classes (such as
 * {@code io.spiffe.provider.SpiffeKeyManager} and {@code SpiffeTrustManager}) and into any code written against
 * java-spiffe.
 * <p>
 * Implementations are used concurrently and must be thread-safe.
 *
 * @author bnasslahsen
 */
public interface SpiffeIdentitySource extends X509Source, AutoCloseable {

    /**
     * The current snapshot; never null once the source has been constructed.
     *
     * @return the current X.509 snapshot
     * @throws io.spiffe.springboot.core.exception.SpiffeIdentityException if no X.509 SVID has been received yet
     */
    X509Snapshot snapshot();

    /**
     * Returns the X.509 SVID of the current snapshot.
     *
     * @return the current X.509 SVID
     * @throws io.spiffe.springboot.core.exception.SpiffeIdentityException if no X.509 SVID has been received yet
     */
    default X509Svid x509Svid() {
        return snapshot().svid();
    }

    /**
     * Returns the X.509 SVID of the current snapshot, as java-spiffe's {@link X509Source} does.
     *
     * @return the current X.509 SVID
     * @throws io.spiffe.springboot.core.exception.SpiffeIdentityException if no X.509 SVID has been received yet
     */
    @Override
    default X509Svid getX509Svid() {
        return x509Svid();
    }

    /**
     * Returns the X.509 bundle of a trust domain from the current snapshot, as java-spiffe's {@link X509Source} does.
     *
     * @param trustDomain the trust domain
     * @return the trust domain's X.509 bundle
     * @throws BundleNotFoundException if the current snapshot has no bundle for the trust domain
     */
    @Override
    default X509Bundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        return x509Bundles().getBundleForTrustDomain(trustDomain);
    }

    /**
     * Returns the X.509 bundles of the current snapshot.
     *
     * @return the current X.509 bundle set
     * @throws io.spiffe.springboot.core.exception.SpiffeIdentityException if no X.509 SVID has been received yet
     */
    default X509BundleSet x509Bundles() {
        return snapshot().bundles();
    }

    /**
     * Returns the SPIFFE ID of the current X.509 SVID.
     *
     * @return the workload's current SPIFFE ID
     * @throws io.spiffe.springboot.core.exception.SpiffeIdentityException if no X.509 SVID has been received yet
     */
    default SpiffeId spiffeId() {
        return x509Svid().getSpiffeId();
    }

    /**
     * A JWT-SVID for the given audiences, served from cache until it nears expiry.
     *
     * @param audience       the required audience; must not be null or blank
     * @param extraAudiences optional further audiences
     * @return a JWT-SVID issued for the requested audiences
     * @throws IllegalArgumentException if {@code audience} is null or blank
     * @throws io.spiffe.springboot.core.exception.SpiffeIdentityException if the backend cannot issue a JWT-SVID
     */
    JwtSvid fetchJwtSvid(String audience, String... extraAudiences);

    /**
     * The cached JWT-SVID for the given audiences, without ever calling the backend on the calling thread.
     * <p>
     * For callers that must not block, such as a reactive pipeline: on an empty result they call
     * {@link #fetchJwtSvid(String, String...)} from a thread that may. The default implementation has no cache to read
     * and always returns empty.
     *
     * @param audience       the required audience; must not be null or blank
     * @param extraAudiences optional further audiences
     * @return a JWT-SVID that needs no fetch, or an empty {@link Optional}
     * @throws IllegalArgumentException if {@code audience} is null or blank
     */
    default Optional<JwtSvid> cachedJwtSvid(String audience, String... extraAudiences) {
        return Optional.empty();
    }

    /**
     * JWT bundles to validate inbound JWT-SVIDs, if this source has any.
     *
     * @return the current JWT bundle set, or an empty {@link Optional} if none has been received (yet)
     */
    Optional<JwtBundleSet> jwtBundles();

    /**
     * Registers a listener that is called on every SVID or bundle rotation, from a thread that is not the transport's.
     * <p>
     * The listener is not called for updates that happened before registration.
     *
     * @param listener the listener to register
     */
    void addListener(SpiffeIdentityListener listener);

    /**
     * Short name of the backend, for health and info output.
     *
     * @return the backend name, for example {@code workload-api}
     */
    String sourceType();

    @Override
    void close();
}
