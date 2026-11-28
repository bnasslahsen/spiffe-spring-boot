package org.springboot.spiffe.autoconfigure.ssl;

import java.security.SecureRandom;
import java.util.Base64;

import org.springboot.spiffe.core.SpiffeIdentitySource;
import org.springboot.spiffe.core.X509Snapshot;
import org.springboot.spiffe.core.tls.SpiffeIdMatcher;
import org.springboot.spiffe.core.tls.SpiffeKeyManager;
import org.springboot.spiffe.core.tls.SpiffeKeyStores;
import org.springboot.spiffe.core.tls.SpiffeManagerFactories;
import org.springboot.spiffe.core.tls.SpiffeTrustManager;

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
