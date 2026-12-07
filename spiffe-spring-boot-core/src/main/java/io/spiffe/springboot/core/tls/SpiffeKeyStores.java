package io.spiffe.springboot.core.tls;

import io.spiffe.provider.SpiffeProviderConstants;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;

import java.security.KeyStore;
import java.security.cert.X509Certificate;

/**
 * In-memory PKCS#12 copies of a snapshot, for servers such as Tomcat that read key stores rather than key managers.
 * <p>
 * The stores are point-in-time copies: they do not follow rotation, so callers must rebuild them when the snapshot
 * changes.
 *
 * @author bnasslahsen
 */
public final class SpiffeKeyStores {

    private SpiffeKeyStores() {
    }

    /**
     * Builds a PKCS#12 key store holding the SVID's private key and certificate chain under
     * {@link SpiffeProviderConstants#DEFAULT_ALIAS}.
     *
     * @param snapshot the snapshot to copy
     * @param password the password protecting the key entry
     * @return a new in-memory key store
     * @throws SpiffeIdentityException if the key store cannot be created or populated, including when {@code snapshot}
     *                                 is null
     */
    public static KeyStore keyStore(X509Snapshot snapshot, char[] password) {
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            store.setKeyEntry(SpiffeProviderConstants.DEFAULT_ALIAS, snapshot.svid().getPrivateKey(), password,
                    snapshot.svid().getChainArray());
            return store;
        } catch (Exception ex) {
            throw new SpiffeIdentityException("cannot build a key store from the X.509 SVID", ex);
        }
    }

    /**
     * Builds a PKCS#12 trust store holding every X.509 authority of every bundle in the snapshot.
     * <p>
     * Entries are aliased {@code <trust-domain>-<n>}, {@code n} being a counter across all bundles. A trust manager
     * built from this store performs plain PKIX validation: it trusts every authority for any peer, does not check that
     * the issuing authority belongs to the peer's trust domain, and does not check the peer's SPIFFE ID. Prefer
     * {@link io.spiffe.provider.SpiffeTrustManager} where the server accepts a trust manager.
     *
     * @param snapshot the snapshot whose bundles are copied
     * @return a new in-memory trust store
     * @throws SpiffeIdentityException if the trust store cannot be created or populated, including when
     *                                 {@code snapshot} is null
     */
    public static KeyStore trustStore(X509Snapshot snapshot) {
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            int i = 0;
            for (var bundle : snapshot.bundles().getBundles().values()) {
                for (X509Certificate authority : bundle.getX509Authorities()) {
                    store.setCertificateEntry(bundle.getTrustDomain().getName() + "-" + (i++), authority);
                }
            }
            return store;
        } catch (Exception ex) {
            throw new SpiffeIdentityException("cannot build a trust store from the X.509 bundles", ex);
        }
    }
}
