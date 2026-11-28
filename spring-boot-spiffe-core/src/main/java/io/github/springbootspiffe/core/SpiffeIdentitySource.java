package io.github.springbootspiffe.core;

import java.util.Optional;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.x509svid.X509Svid;

/**
 * The workload's live SPIFFE identity, whether it comes from a node agent (SPIRE, swa-agent) or an agentless exchange.
 *
 * @author bnasslahsen
 */
public interface SpiffeIdentitySource extends AutoCloseable {

	/** The current snapshot; never null once the source has been constructed. */
	X509Snapshot snapshot();

	default X509Svid x509Svid() {
		return snapshot().svid();
	}

	default X509BundleSet x509Bundles() {
		return snapshot().bundles();
	}

	default SpiffeId spiffeId() {
		return x509Svid().getSpiffeId();
	}

	/** A JWT-SVID for the given audiences, served from cache until it nears expiry. */
	JwtSvid fetchJwtSvid(String audience, String... extraAudiences);

	/** JWT bundles to validate inbound JWT-SVIDs, if this source has any. */
	Optional<JwtBundleSet> jwtBundles();

	/** Called on every SVID or bundle rotation, from a thread that is not the transport's. */
	void addListener(SpiffeIdentityListener listener);

	/** Short name of the backend, for health and info output. */
	String sourceType();

	@Override
	void close();
}
