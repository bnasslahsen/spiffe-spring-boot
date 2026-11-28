package io.github.springbootspiffe.swa.agentless.exchange;

import java.io.ByteArrayInputStream;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Objects;

import com.google.protobuf.ByteString;

/**
 * An X.509 SVID issued by the SWA IdentityExchange service, together with the ephemeral private key that matches it.
 *
 * @author bnasslahsen
 */
public record X509Svid(String spiffeId, List<X509Certificate> certChain, PrivateKey privateKey, Instant expiresAt) {

	public X509Svid {
		Objects.requireNonNull(spiffeId, "spiffeId");
		Objects.requireNonNull(privateKey, "privateKey");
		certChain = List.copyOf(certChain);
		if (certChain.isEmpty()) {
			throw new IllegalArgumentException("certChain is empty — an SVID with no leaf certificate is not an SVID");
		}
	}

	static X509Svid fromDerChain(String spiffeId, List<ByteString> derCerts, PrivateKey privateKey, Instant expiresAt) {
		try {
			CertificateFactory factory = CertificateFactory.getInstance("X.509");
			List<X509Certificate> chain = new ArrayList<>(derCerts.size());
			for (ByteString der : derCerts) {
				chain.add((X509Certificate) factory.generateCertificate(new ByteArrayInputStream(der.toByteArray())));
			}
			return new X509Svid(spiffeId, chain, privateKey, expiresAt);
		}
		catch (CertificateException ex) {
			throw new SwaServerException("server returned an x509_svid whose cert_chain will not parse as DER", ex);
		}
	}

	/** The leaf certificate, PEM encoded. */
	public String leafCertPem() {
		return Pem.encode("CERTIFICATE", encoded(certChain.get(0)));
	}

	/** The whole chain, PEM encoded, leaf first — the order a TLS key manager wants it in. */
	public String certChainPem() {
		StringBuilder out = new StringBuilder();
		for (X509Certificate cert : certChain) {
			out.append(Pem.encode("CERTIFICATE", encoded(cert)));
		}
		return out.toString();
	}

	/** The private key as unencrypted PKCS#8 PEM — this is key material; do not log it and do not persist it. */
	public String privateKeyPem() {
		return Pem.encode("PRIVATE KEY", privateKey.getEncoded());
	}

	private static byte[] encoded(X509Certificate cert) {
		try {
			return cert.getEncoded();
		}
		catch (CertificateException ex) {
			throw new SwaIdentityException("cannot re-encode a certificate that was just parsed", ex);
		}
	}

	/** Overridden so neither the key nor the certificate bytes end up in a log line. */
	@Override
	public String toString() {
		return "X509Svid[spiffeId=" + spiffeId + ", chainLength=" + certChain.size() + ", expiresAt=" + expiresAt + "]";
	}

	/** PEM is 64-character base64 lines between two markers, and nothing else. */
	static final class Pem {

		private Pem() {
		}

		static String encode(String label, byte[] der) {
			String body = Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(der);
			return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n";
		}
	}
}
