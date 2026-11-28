package io.github.springbootspiffe.autoconfigure.ssl;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

import io.github.springbootspiffe.core.SpiffeIdentityListener;
import io.github.springbootspiffe.core.SpiffeIdentitySource;
import io.github.springbootspiffe.core.X509Snapshot;
import io.github.springbootspiffe.core.tls.SpiffeIdMatcher;

import org.springframework.boot.autoconfigure.ssl.SslBundleRegistrar;
import org.springframework.boot.ssl.SslBundleRegistry;

/**
 * Registers the SPIFFE bundles and re-registers them on every SVID rotation, which is what makes Tomcat reload its certificate.
 *
 * @author bnasslahsen
 */
public class SpiffeSslBundleRegistrar implements SslBundleRegistrar, SpiffeIdentityListener {

	private static final Logger log = Logger.getLogger(SpiffeSslBundleRegistrar.class.getName());

	private final SpiffeIdentitySource source;

	private final Map<String, SpiffeIdMatcher> bundles;

	private volatile SslBundleRegistry registry;

	public SpiffeSslBundleRegistrar(SpiffeIdentitySource source, Map<String, SpiffeIdMatcher> bundles) {
		this.source = source;
		this.bundles = new LinkedHashMap<>(bundles);
	}

	public Map<String, SpiffeIdMatcher> bundles() {
		return Map.copyOf(this.bundles);
	}

	@Override
	public void registerBundles(SslBundleRegistry registry) {
		X509Snapshot snapshot = this.source.snapshot();
		this.bundles.forEach((name, matcher) -> registry.registerBundle(name, new SpiffeSslBundle(this.source, matcher, snapshot)));
		this.registry = registry;
		this.source.addListener(this);
	}

	@Override
	public void onX509Update(X509Snapshot snapshot) {
		SslBundleRegistry current = this.registry;
		if (current == null) {
			return;
		}
		this.bundles.forEach((name, matcher) -> {
			try {
				current.updateBundle(name, new SpiffeSslBundle(this.source, matcher, snapshot));
			}
			catch (RuntimeException ex) {
				log.log(Level.WARNING, "could not refresh SSL bundle '" + name + "' after SVID rotation", ex);
			}
		});
		log.fine(() -> "SPIFFE SSL bundles " + this.bundles.keySet() + " refreshed; new SVID expires " + snapshot.expiresAt());
	}
}
