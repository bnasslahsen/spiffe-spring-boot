package io.github.springbootspiffe.core.tls;

import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;

import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.svid.x509svid.X509SvidValidator;

/**
 * Verifies a peer X.509-SVID against the live bundles and the allowed SPIFFE IDs; being Extended, JSSE adds no hostname check on top.
 *
 * @author bnasslahsen
 */
public final class SpiffeTrustManager extends X509ExtendedTrustManager {

	private final Supplier<X509BundleSet> bundles;

	private final SpiffeIdMatcher allowed;

	public SpiffeTrustManager(Supplier<X509BundleSet> bundles, SpiffeIdMatcher allowed) {
		this.bundles = Objects.requireNonNull(bundles, "bundles");
		this.allowed = Objects.requireNonNull(allowed, "allowed");
	}

	public SpiffeId verify(X509Certificate[] chain) throws CertificateException {
		if (chain == null || chain.length == 0) {
			throw new CertificateException("peer presented no certificate");
		}
		SpiffeId id = SpiffeCertificates.requireSpiffeId(chain[0]);
		List<X509Certificate> list = Arrays.asList(chain);
		try {
			X509SvidValidator.verifyChain(list, this.bundles.get());
		}
		catch (BundleNotFoundException ex) {
			throw new CertificateException("no trusted bundle for trust domain " + id.getTrustDomain(), ex);
		}
		if (!this.allowed.matches(id)) {
			throw new CertificateException("peer SPIFFE ID " + id + " is not " + this.allowed);
		}
		return id;
	}

	@Override
	public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
		verify(chain);
	}

	@Override
	public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
		verify(chain);
	}

	@Override
	public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
		verify(chain);
	}

	@Override
	public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
		verify(chain);
	}

	@Override
	public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
		verify(chain);
	}

	@Override
	public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
		verify(chain);
	}

	@Override
	public X509Certificate[] getAcceptedIssuers() {
		return this.bundles.get().getBundles().values().stream()
				.flatMap(bundle -> bundle.getX509Authorities().stream())
				.toArray(X509Certificate[]::new);
	}
}
