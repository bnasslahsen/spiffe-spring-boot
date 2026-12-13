package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.core.SpiffeIdentityListener;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.boot.autoconfigure.ssl.SslBundleRegistrar;
import org.springframework.boot.ssl.SslBundleRegistry;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Registers the SPIFFE bundles and re-registers them on every SVID rotation, which is what makes Tomcat reload its
 * certificate.
 * <p>
 * On {@link #registerBundles(SslBundleRegistry)} it registers one {@link SpiffeSslBundle} per configured name and
 * subscribes to the identity source. Each later X.509 update replaces every bundle in the registry with one built from
 * the new snapshot. A bundle that fails to refresh is logged as a warning and the other bundles are still refreshed;
 * updates that arrive before the bundles are first registered are ignored.
 *
 * @author bnasslahsen
 */
public class SpiffeSslBundleRegistrar implements SslBundleRegistrar, SpiffeIdentityListener {

    private static final Log log = LogFactory.getLog(SpiffeSslBundleRegistrar.class);

    private final SpiffeIdentitySource source;

    private final Map<String, SpiffeIdMatcher> bundles;

    private final AtomicReference<SslBundleRegistry> registry = new AtomicReference<>();

    /**
     * Creates a registrar for the given bundles.
     *
     * @param source  the identity source providing the X.509 SVID and bundles
     * @param bundles the peer allow-list per bundle name, in registration order; copied
     */
    public SpiffeSslBundleRegistrar(SpiffeIdentitySource source, Map<String, SpiffeIdMatcher> bundles) {
        this.source = source;
        this.bundles = new LinkedHashMap<>(bundles);
    }

    /**
     * Returns the peer allow-list of each bundle this registrar manages.
     *
     * @return an unmodifiable copy of the bundle names and their allow-lists, without guaranteed iteration order
     */
    public Map<String, SpiffeIdMatcher> bundles() {
        return Map.copyOf(this.bundles);
    }

    @Override
    public void registerBundles(SslBundleRegistry registry) {
        X509Snapshot snapshot = this.source.snapshot();
        this.bundles.forEach((name, matcher) -> registry.registerBundle(name, new SpiffeSslBundle(this.source, matcher, snapshot)));
        this.registry.set(registry);
        this.source.addListener(this);
    }

    @Override
    public void onX509Update(X509Snapshot snapshot) {
        SslBundleRegistry current = this.registry.get();
        if (current == null) {
            return;
        }
        this.bundles.forEach((name, matcher) -> {
            try {
                current.updateBundle(name, new SpiffeSslBundle(this.source, matcher, snapshot));
            } catch (RuntimeException ex) {
                log.warn("could not refresh SSL bundle '" + name + "' after SVID rotation", ex);
            }
        });
        if (log.isDebugEnabled()) {
            log.debug("SPIFFE SSL bundles " + this.bundles.keySet() + " refreshed; new SVID expires " + snapshot.expiresAt());
        }
    }
}
