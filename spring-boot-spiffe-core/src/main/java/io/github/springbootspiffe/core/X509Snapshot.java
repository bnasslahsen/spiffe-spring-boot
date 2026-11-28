package io.github.springbootspiffe.core;

import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Objects;

import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.svid.x509svid.X509Svid;

/**
 * One immutable X.509 SVID together with the bundles it should be checked against.
 *
 * @author bnasslahsen
 */
public record X509Snapshot(X509Svid svid, X509BundleSet bundles, Instant receivedAt) {

	public X509Snapshot {
		Objects.requireNonNull(svid, "svid");
		Objects.requireNonNull(bundles, "bundles");
		Objects.requireNonNull(receivedAt, "receivedAt");
	}

	public X509Certificate leaf() {
		return this.svid.getLeaf();
	}

	public Instant expiresAt() {
		return leaf().getNotAfter().toInstant();
	}

	public Instant issuedAt() {
		return leaf().getNotBefore().toInstant();
	}
}
