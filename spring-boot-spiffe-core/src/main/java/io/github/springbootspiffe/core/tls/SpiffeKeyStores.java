package io.github.springbootspiffe.core.tls;

import java.security.KeyStore;
import java.security.cert.X509Certificate;

import io.github.springbootspiffe.core.SpiffeIdentityException;
import io.github.springbootspiffe.core.X509Snapshot;

/**
 * In-memory PKCS#12 copies of a snapshot, for servers such as Tomcat that read key stores rather than key managers.
 *
 * @author bnasslahsen
 */
public final class SpiffeKeyStores {

	private SpiffeKeyStores() {
	}

	public static KeyStore keyStore(X509Snapshot snapshot, char[] password) {
		try {
			KeyStore store = KeyStore.getInstance("PKCS12");
			store.load(null, null);
			store.setKeyEntry(SpiffeKeyManager.ALIAS, snapshot.svid().getPrivateKey(), password,
					snapshot.svid().getChainArray());
			return store;
		}
		catch (Exception ex) {
			throw new SpiffeIdentityException("cannot build a key store from the X.509 SVID", ex);
		}
	}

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
		}
		catch (Exception ex) {
			throw new SpiffeIdentityException("cannot build a trust store from the X.509 bundles", ex);
		}
	}
}
