package io.spiffe.springboot.core.tls;

import io.spiffe.springboot.core.X509Snapshot;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;
import java.net.Socket;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Presents whatever X.509 SVID is current at handshake time, so rotation needs no SSLContext rebuild.
 * <p>
 * Every alias query returns {@link #ALIAS}, whatever the requested key type or issuers. The certificate chain and the
 * private key are read from the supplier on each call; if the supplier throws (for example because no SVID has been
 * received yet), the exception propagates into the handshake.
 *
 * @author bnasslahsen
 */
public final class SpiffeKeyManager extends X509ExtendedKeyManager {

    /** The single alias under which the SVID is exposed, also used by {@link SpiffeKeyStores}. */
    public static final String ALIAS = "spiffe";

    private final Supplier<X509Snapshot> snapshot;

    /**
     * Creates a key manager backed by the given snapshot supplier.
     *
     * @param snapshot supplies the current X.509 snapshot; called whenever the chain or the key is requested
     * @throws NullPointerException if {@code snapshot} is null
     */
    public SpiffeKeyManager(Supplier<X509Snapshot> snapshot) {
        this.snapshot = Objects.requireNonNull(snapshot, "snapshot");
    }

    @Override
    public String[] getClientAliases(String keyType, Principal[] issuers) {
        return new String[] { ALIAS };
    }

    @Override
    public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
        return ALIAS;
    }

    @Override
    public String chooseEngineClientAlias(String[] keyTypes, Principal[] issuers, SSLEngine engine) {
        return ALIAS;
    }

    @Override
    public String[] getServerAliases(String keyType, Principal[] issuers) {
        return new String[] { ALIAS };
    }

    @Override
    public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
        return ALIAS;
    }

    @Override
    public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
        return ALIAS;
    }

    @Override
    public X509Certificate[] getCertificateChain(String alias) {
        return ALIAS.equals(alias) ? this.snapshot.get().svid().getChainArray() : null;
    }

    @Override
    public PrivateKey getPrivateKey(String alias) {
        return ALIAS.equals(alias) ? this.snapshot.get().svid().getPrivateKey() : null;
    }
}
