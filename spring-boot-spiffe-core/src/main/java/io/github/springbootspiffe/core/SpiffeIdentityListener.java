package io.github.springbootspiffe.core;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;

/** Notified when the identity rotates. */
public interface SpiffeIdentityListener {

	void onX509Update(X509Snapshot snapshot);

	default void onJwtBundlesUpdate(JwtBundleSet bundles) {
	}
}
