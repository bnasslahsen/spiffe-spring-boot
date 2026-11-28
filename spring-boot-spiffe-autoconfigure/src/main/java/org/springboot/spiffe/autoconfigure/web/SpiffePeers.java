package org.springboot.spiffe.autoconfigure.web;

import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Optional;

import io.spiffe.spiffeid.SpiffeId;
import org.springboot.spiffe.core.tls.SpiffeCertificates;

/**
 * Where the caller's SPIFFE ID is kept on a request, and how it is read off a certificate chain.
 *
 * @author bnasslahsen
 */
public final class SpiffePeers {

	/** Request (servlet) or exchange (reactive) attribute holding the caller's SpiffeId. */
	public static final String ATTRIBUTE = SpiffePeers.class.getName() + ".peer";

	private SpiffePeers() {
	}

	public static Optional<SpiffeId> fromChain(Object chain) {
		if (chain instanceof X509Certificate[] certs && certs.length > 0) {
			return SpiffeCertificates.spiffeId(certs[0]);
		}
		if (chain instanceof Certificate[] certs && certs.length > 0 && certs[0] instanceof X509Certificate leaf) {
			return SpiffeCertificates.spiffeId(leaf);
		}
		return Optional.empty();
	}

	static Object convert(SpiffeId id, Class<?> type) {
		if (id == null) {
			return null;
		}
		return String.class.equals(type) ? id.toString() : id;
	}
}
