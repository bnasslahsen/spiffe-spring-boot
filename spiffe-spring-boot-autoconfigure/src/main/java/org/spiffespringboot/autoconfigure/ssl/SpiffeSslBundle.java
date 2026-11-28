package org.spiffespringboot.autoconfigure.ssl;

import java.security.SecureRandom;
import java.util.Base64;

import org.spiffespringboot.core.SpiffeIdentitySource;
import org.spiffespringboot.core.X509Snapshot;
import org.spiffespringboot.core.tls.SpiffeIdMatcher;
import org.spiffespringboot.core.tls.SpiffeKeyManager;
import org.spiffespringboot.core.tls.SpiffeKeyStores;
import org.spiffespringboot.core.tls.SpiffeManagerFactories;
import org.spiffespringboot.core.tls.SpiffeTrustManager;

import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundleKey;
import org.springframework.boot.ssl.SslManagerBundle;
import org.springframework.boot.ssl.SslOptions;
import org.springframework.boot.ssl.SslStoreBundle;

/**
 * An SslBundle with live managers (Netty, HTTP clients pick up rotation by themselves) and a store snapshot (Tomcat reloads it on update).
 *
 * @author bnasslahsen
 */
public final class SpiffeSslBundle implements SslBundle {

	private static final SecureRandom RANDOM = new SecureRandom();

	private final SslStoreBundle stores;

	private final SslBundleKey key;

	private final SslManagerBundle managers;

	private final SpiffeIdMatcher allowed;

	public SpiffeSslBundle(SpiffeIdentitySource source, SpiffeIdMatcher allowed, X509Snapshot snapshot) {
		this.allowed = allowed;
		String password = randomPassword();
		this.stores = SslStoreBundle.of(SpiffeKeyStores.keyStore(snapshot, password.toCharArray()), password,
				SpiffeKeyStores.trustStore(snapshot));
		this.key = SslBundleKey.of(password, SpiffeKeyManager.ALIAS);
		this.managers = SslManagerBundle.of(
				SpiffeManagerFactories.keyManagerFactory(new SpiffeKeyManager(source::snapshot)),
				SpiffeManagerFactories.trustManagerFactory(new SpiffeTrustManager(source::x509Bundles, allowed)));
	}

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

	private static String randomPassword() {
		byte[] bytes = new byte[18];
		RANDOM.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	@Override
	public String toString() {
		return "SpiffeSslBundle[" + this.allowed + "]";
	}
}
