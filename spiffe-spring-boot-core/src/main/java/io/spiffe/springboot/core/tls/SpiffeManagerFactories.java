package io.spiffe.springboot.core.tls;

import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeTrustManager;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.KeyManagerFactorySpi;
import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.TrustManagerFactorySpi;
import java.security.KeyStore;
import java.security.Provider;

/**
 * Wraps the live SPIFFE managers in factories, for APIs (Spring SslManagerBundle, Netty) that only accept factories.
 * <p>
 * The returned factories ignore {@code init} calls and always return the wrapped manager instance, so rotation keeps
 * working through that live manager.
 *
 * @author bnasslahsen
 */
public final class SpiffeManagerFactories {

    private static final String ALGORITHM = "spiffe";

    private static final Provider PROVIDER = new Provider(ALGORITHM, "1.0", "SPIFFE managers") {
    };

    private SpiffeManagerFactories() {
    }

    /**
     * Wraps a SPIFFE key manager in a key manager factory.
     *
     * @param keyManager the live key manager to expose; not checked for null
     * @return a factory whose {@code getKeyManagers()} returns an array holding only {@code keyManager}
     */
    public static KeyManagerFactory keyManagerFactory(SpiffeKeyManager keyManager) {
        return new FixedKeyManagerFactory(keyManager);
    }

    /**
     * Wraps a SPIFFE trust manager in a trust manager factory.
     *
     * @param trustManager the live trust manager to expose; not checked for null
     * @return a factory whose {@code getTrustManagers()} returns an array holding only {@code trustManager}
     */
    public static TrustManagerFactory trustManagerFactory(SpiffeTrustManager trustManager) {
        return new FixedTrustManagerFactory(trustManager);
    }

    /**
     * Wraps a composite trust manager in a {@link TrustManagerFactory} that always returns it.
     *
     * @param trustManager the trust manager to return
     * @return a trust manager factory whose only trust manager is {@code trustManager}
     */
    public static TrustManagerFactory trustManagerFactory(CompositeSpiffeTrustManager trustManager) {
        return new FixedTrustManagerFactory(trustManager);
    }

    private static final class FixedKeyManagerFactory extends KeyManagerFactory {

        FixedKeyManagerFactory(KeyManager keyManager) {
            super(new KeyManagerFactorySpi() {
                @Override
                protected void engineInit(KeyStore ks, char[] password) {
                    // The live SPIFFE key manager needs no key store.
                }

                @Override
                protected void engineInit(ManagerFactoryParameters spec) {
                    // Parameters are ignored: the factory always returns the wrapped live manager.
                }

                @Override
                protected KeyManager[] engineGetKeyManagers() {
                    return new KeyManager[] { keyManager };
                }
            }, PROVIDER, ALGORITHM);
        }
    }

    private static final class FixedTrustManagerFactory extends TrustManagerFactory {

        FixedTrustManagerFactory(TrustManager trustManager) {
            super(new TrustManagerFactorySpi() {
                @Override
                protected void engineInit(KeyStore ks) {
                    // The live SPIFFE trust manager needs no trust store.
                }

                @Override
                protected void engineInit(ManagerFactoryParameters spec) {
                    // Parameters are ignored: the factory always returns the wrapped live manager.
                }

                @Override
                protected TrustManager[] engineGetTrustManagers() {
                    return new TrustManager[] { trustManager };
                }
            }, PROVIDER, ALGORITHM);
        }
    }
}
