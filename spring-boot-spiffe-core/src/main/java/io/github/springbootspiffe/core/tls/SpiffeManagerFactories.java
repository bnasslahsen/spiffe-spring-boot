package io.github.springbootspiffe.core.tls;

import java.security.KeyStore;
import java.security.Provider;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.KeyManagerFactorySpi;
import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.TrustManagerFactorySpi;

/**
 * Wraps the live SPIFFE managers in factories, for APIs (Spring SslManagerBundle, Netty) that only accept factories.
 *
 * @author bnasslahsen
 */
public final class SpiffeManagerFactories {

	private static final Provider PROVIDER = new Provider("spiffe", "1.0", "SPIFFE managers") {
	};

	private SpiffeManagerFactories() {
	}

	public static KeyManagerFactory keyManagerFactory(SpiffeKeyManager keyManager) {
		return new FixedKeyManagerFactory(keyManager);
	}

	public static TrustManagerFactory trustManagerFactory(SpiffeTrustManager trustManager) {
		return new FixedTrustManagerFactory(trustManager);
	}

	private static final class FixedKeyManagerFactory extends KeyManagerFactory {

		FixedKeyManagerFactory(KeyManager keyManager) {
			super(new KeyManagerFactorySpi() {
				@Override
				protected void engineInit(KeyStore ks, char[] password) {
				}

				@Override
				protected void engineInit(ManagerFactoryParameters spec) {
				}

				@Override
				protected KeyManager[] engineGetKeyManagers() {
					return new KeyManager[] { keyManager };
				}
			}, PROVIDER, "spiffe");
		}
	}

	private static final class FixedTrustManagerFactory extends TrustManagerFactory {

		FixedTrustManagerFactory(TrustManager trustManager) {
			super(new TrustManagerFactorySpi() {
				@Override
				protected void engineInit(KeyStore ks) {
				}

				@Override
				protected void engineInit(ManagerFactoryParameters spec) {
				}

				@Override
				protected TrustManager[] engineGetTrustManagers() {
					return new TrustManager[] { trustManager };
				}
			}, PROVIDER, "spiffe");
		}
	}
}
