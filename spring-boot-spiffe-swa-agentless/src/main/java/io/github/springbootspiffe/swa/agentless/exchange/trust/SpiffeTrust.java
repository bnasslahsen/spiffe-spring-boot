package io.github.springbootspiffe.swa.agentless.exchange.trust;

import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

import io.github.springbootspiffe.swa.agentless.exchange.SwaIdentityException;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.InvalidSpiffeIdException;
import io.spiffe.exception.X509BundleException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509SvidValidator;

/**
 * Verifies swa-server by the SPIFFE identity in its certificate rather than by a hostname.
 *
 * @author bnasslahsen
 */
public final class SpiffeTrust {

	private SpiffeTrust() {
	}

	/** Builds a single trust manager, verifying the chain against the bundle and the peer against {@code serverSpiffeId}. */
	public static TrustManager[] trustManagers(String trustDomain, String serverSpiffeId, byte[] bundlePem) {
		if (bundlePem == null || bundlePem.length == 0) {
			// A misconfigured or empty bundle URL would otherwise surface as an unexplained TLS handshake failure.
			throw new SwaIdentityException("no CA bundle for trust domain \"" + trustDomain
					+ "\": swa-server's certificate is issued by the trust domain's own CA, which no public"
					+ " root signs, so a bundle is required rather than a default");
		}
		TrustDomain domain;
		SpiffeId expected;
		try {
			domain = TrustDomain.parse(trustDomain);
			expected = SpiffeId.parse(serverSpiffeId);
		}
		catch (InvalidSpiffeIdException | IllegalArgumentException ex) {
			throw new SwaIdentityException("cannot verify a server in trust domain \"" + trustDomain + "\" as \""
					+ serverSpiffeId + "\": " + ex.getMessage(), ex);
		}
		X509Bundle bundle;
		try {
			bundle = X509Bundle.parse(domain, bundlePem);
		}
		catch (X509BundleException ex) {
			throw new SwaIdentityException("the CA bundle for trust domain \"" + trustDomain + "\" is not usable ("
					+ bundlePem.length + " bytes): " + ex.getMessage(), ex);
		}
		if (bundle.getX509Authorities().isEmpty()) {
			// Parsing accepts a document with no certificates; an empty bundle behaves like a missing one.
			throw new SwaIdentityException("the CA bundle for trust domain \"" + trustDomain
					+ "\" contains no certificates (" + bundlePem.length + " bytes)");
		}
		return new TrustManager[] { new SpiffeIdTrustManager(bundle, expected) };
	}

	/** The two checks, and nothing else — hostname verification is deliberately not among them. */
	private static final class SpiffeIdTrustManager extends X509ExtendedTrustManager {

		private final X509Bundle bundle;

		private final SpiffeId expected;

		private SpiffeIdTrustManager(X509Bundle bundle, SpiffeId expected) {
			this.bundle = bundle;
			this.expected = expected;
		}

		private void checkServer(X509Certificate[] chain) throws CertificateException {
			if (chain == null || chain.length == 0) {
				throw new CertificateException("the server presented no certificate");
			}
			List<X509Certificate> certs = Arrays.asList(chain);
			try {
				// The whole chain is verified, not just the leaf, since an intermediate cert needs it too.
				X509SvidValidator.verifyChain(certs, this.bundle);
			}
			catch (BundleNotFoundException ex) {
				// The peer's certificate names a trust domain this client holds no bundle for.
				throw new CertificateException("no CA bundle for the trust domain the server's certificate names,"
						+ " expected " + this.bundle.getTrustDomain(), ex);
			}
			X509SvidValidator.verifySpiffeId(chain[0], () -> Set.of(this.expected));
		}

		/** Refused rather than implemented: this trust manager is configured with the server's identity, not a client's. */
		private void refuseClient() throws CertificateException {
			throw new CertificateException("this trust manager verifies servers only: it is configured with "
					+ this.expected + ", which is not an identity a client would present");
		}

		@Override
		public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
			checkServer(chain);
		}

		@Override
		public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
				throws CertificateException {
			checkServer(chain);
		}

		@Override
		public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
				throws CertificateException {
			checkServer(chain);
		}

		@Override
		public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
			refuseClient();
		}

		@Override
		public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
				throws CertificateException {
			refuseClient();
		}

		@Override
		public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
				throws CertificateException {
			refuseClient();
		}

		@Override
		public X509Certificate[] getAcceptedIssuers() {
			return this.bundle.getX509Authorities().toArray(new X509Certificate[0]);
		}
	}
}
