package io.spiffe.springboot.core.tls;

import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.svid.x509svid.X509SvidValidator;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;
import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Verifies a peer X.509-SVID against the live bundles and the allowed SPIFFE IDs; being Extended, JSSE adds no hostname
 * check on top.
 * <p>
 * Every {@code checkClientTrusted} and {@code checkServerTrusted} variant delegates to
 * {@link #verify(X509Certificate[])} and ignores the auth type, socket and engine. The bundle set is read from the
 * supplier on every check, so bundle rotation applies to the next handshake. Verification fails closed: any problem
 * with the peer's chain or SPIFFE ID raises a {@link CertificateException}.
 *
 * @author bnasslahsen
 */
public final class SpiffeTrustManager extends X509ExtendedTrustManager {

    private final Supplier<X509BundleSet> bundles;

    private final SpiffeIdMatcher allowed;

    /**
     * Creates a trust manager.
     *
     * @param bundles supplies the current X.509 bundles; called on every check
     * @param allowed the peer SPIFFE IDs to accept
     * @throws NullPointerException if any argument is null
     */
    public SpiffeTrustManager(Supplier<X509BundleSet> bundles, SpiffeIdMatcher allowed) {
        this.bundles = Objects.requireNonNull(bundles, "bundles");
        this.allowed = Objects.requireNonNull(allowed, "allowed");
    }

    /**
     * Verifies a peer certificate chain and returns the peer's SPIFFE ID.
     * <p>
     * In order: the leaf must carry exactly one {@code spiffe://} URI SAN holding a valid SPIFFE ID; the chain must
     * pass {@code X509SvidValidator.verifyChain}, which checks the leaf against the X.509-SVID profile and validates
     * the chain against the authorities of the bundle for the leaf's trust domain; finally the SPIFFE ID must be
     * accepted by the matcher. If the bundle supplier throws or returns null, that unchecked exception propagates
     * instead of a {@link CertificateException}.
     *
     * @param chain the peer's certificate chain, leaf first
     * @return the verified and allowed SPIFFE ID of the peer
     * @throws CertificateException if the chain is null or empty, the leaf has no single valid SPIFFE ID, no bundle
     *                              exists for its trust domain, the chain does not validate, or the SPIFFE ID is not
     *                              allowed
     */
    public SpiffeId verify(X509Certificate[] chain) throws CertificateException {
        if (chain == null || chain.length == 0) {
            throw new CertificateException("peer presented no certificate");
        }
        SpiffeId id = SpiffeCertificates.requireSpiffeId(chain[0]);
        List<X509Certificate> list = Arrays.asList(chain);
        try {
            X509SvidValidator.verifyChain(list, this.bundles.get());
        } catch (BundleNotFoundException ex) {
            throw new CertificateException("no trusted bundle for trust domain " + id.getTrustDomain(), ex);
        }
        if (!this.allowed.matches(id)) {
            throw new CertificateException("peer SPIFFE ID " + id + " is not " + this.allowed);
        }
        return id;
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        verify(chain);
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        verify(chain);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
        verify(chain);
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
        verify(chain);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
        verify(chain);
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
        verify(chain);
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
        return this.bundles.get().getBundles().values().stream()
                .flatMap(bundle -> bundle.getX509Authorities().stream())
                .toArray(X509Certificate[]::new);
    }
}
