package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeProviderConstants;
import io.spiffe.provider.SpiffeSslContextFactory;
import io.spiffe.provider.SpiffeSslContextFactory.SslContextOptions;
import io.spiffe.provider.SpiffeTrustManager;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.tls.CompositeSpiffeTrustManager;
import io.spiffe.springboot.core.tls.FullHandshakeSslContext;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.core.tls.SpiffeKeyStores;
import io.spiffe.springboot.core.tls.SpiffeManagerFactories;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundleKey;
import org.springframework.boot.ssl.SslManagerBundle;
import org.springframework.boot.ssl.SslOptions;
import org.springframework.boot.ssl.SslStoreBundle;

import javax.net.ssl.SSLContext;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * An SslBundle with live managers (Netty, HTTP clients pick up rotation by themselves) and a store snapshot (Tomcat
 * reloads it on update).
 * <p>
 * The key manager always serves the identity source's current X.509 SVID, and the trust manager verifies peers
 * against the current X.509 bundles and then checks their SPIFFE ID against the allow-list. The key store and trust
 * store are in-memory PKCS#12 copies of the snapshot given at construction, protected by a random per-instance
 * password; the trust store holds the CA certificates of every trust domain in that snapshot and carries no SPIFFE ID
 * allow-list, so a consumer that reads the stores instead of the managers does not apply the allow-list.
 * <p>
 * {@link #createSslContext()} returns a context from java-spiffe's {@link SpiffeSslContextFactory}, which also
 * validates the peer when a TLS session is resumed; contexts built from the managers alone do not.
 *
 * @author bnasslahsen
 */
public final class SpiffeSslBundle implements SslBundle {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final SslStoreBundle stores;

    private final SslBundleKey key;

    private final SslManagerBundle managers;

    private final SpiffeIdentitySource source;

    private final SpiffeIdMatcher allowed;

    private final CompositeSpiffeTrustManager compositeTrust;

    /**
     * Creates a bundle for the given identity source and peer allow-list.
     *
     * @param source   the identity source the managers read the current SVID and bundles from
     * @param allowed  the peer SPIFFE IDs the trust manager accepts
     * @param snapshot the snapshot the key store and trust store are built from
     * @throws io.spiffe.springboot.core.exception.SpiffeIdentityException if the key store or trust store cannot be
     *                                                                      built from the snapshot
     */
    public SpiffeSslBundle(SpiffeIdentitySource source, SpiffeIdMatcher allowed, X509Snapshot snapshot) {
        this(source, allowed, snapshot, null);
    }

    /**
     * Creates a bundle that also trusts peers without an X.509-SVID, as the composite trust manager says.
     * <p>
     * Such a bundle's {@link #createSslContext() context} does not resume TLS sessions: every connection is a full
     * handshake, so every peer goes through the trust manager. Its trust store still holds the SPIFFE authorities
     * only.
     *
     * @param source         the identity source the key and trust managers read on every handshake
     * @param allowed        the SPIFFE IDs accepted from a peer that presents an X.509-SVID
     * @param snapshot       the SVID and bundles the key and trust stores are built from
     * @param compositeTrust the trust manager to use, or {@code null} for the SPIFFE trust manager alone
     */
    public SpiffeSslBundle(SpiffeIdentitySource source, SpiffeIdMatcher allowed, X509Snapshot snapshot,
            CompositeSpiffeTrustManager compositeTrust) {
        this.source = source;
        this.allowed = allowed;
        this.compositeTrust = compositeTrust;
        String password = randomPassword();
        this.stores = SslStoreBundle.of(SpiffeKeyStores.keyStore(snapshot, password.toCharArray()), password,
                SpiffeKeyStores.trustStore(snapshot));
        this.key = SslBundleKey.of(password, SpiffeProviderConstants.DEFAULT_ALIAS);
        this.managers = SslManagerBundle.of(
                SpiffeManagerFactories.keyManagerFactory(new SpiffeKeyManager(source)),
                (compositeTrust != null) ? SpiffeManagerFactories.trustManagerFactory(compositeTrust)
                        : SpiffeManagerFactories.trustManagerFactory(new SpiffeTrustManager(source, allowed)));
    }

    /**
     * Returns the peer SPIFFE IDs this bundle's trust manager accepts.
     *
     * @return the peer allow-list
     */
    public SpiffeIdMatcher allowed() {
        return this.allowed;
    }

    @Override
    public SslStoreBundle getStores() {
        return this.stores;
    }

    @Override
    public SslBundleKey getKey() {
        return this.key;
    }

    @Override
    public SslOptions getOptions() {
        return SslOptions.NONE;
    }

    @Override
    public String getProtocol() {
        return SslBundle.DEFAULT_PROTOCOL;
    }

    @Override
    public SslManagerBundle getManagers() {
        return this.managers;
    }

    @Override
    public SSLContext createSslContext() {
        if (this.compositeTrust != null) {
            // java-spiffe's factory validates resumed sessions for its own trust manager only; this one never resumes.
            return FullHandshakeSslContext.create(getProtocol(), new SpiffeKeyManager(this.source), this.compositeTrust);
        }
        try {
            return SpiffeSslContextFactory.getSslContext(SslContextOptions.builder()
                    .x509Source(this.source)
                    .spiffeIdVerifier(this.allowed)
                    .sslProtocol(getProtocol())
                    .build());
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("could not create the SPIFFE SSL context", ex);
        }
    }

    private static String randomPassword() {
        byte[] bytes = new byte[18];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @Override
    public String toString() {
        return "SpiffeSslBundle[" + ((this.compositeTrust != null) ? this.compositeTrust : this.allowed) + "]";
    }
}
