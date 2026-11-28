package io.github.springbootspiffe.swa.agentless.exchange;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;

/**
 * A throwaway certificate authority, so the TLS behaviour of this SDK can be tested without a live SWA server.
 *
 * @author bnasslahsen
 */
public final class TestPki {

	private static final String CA_DN = "CN=swa-test-ca";

	private final KeyPair caKeyPair;

	private final X509Certificate caCert;

	private final byte[] caDer;

	private final byte[] caPem;

	public TestPki() throws Exception {
		this.caKeyPair = keyPair();
		X500Name subject = new X500Name(CA_DN);
		this.caCert = sign(certificateBuilder(subject, subject, this.caKeyPair.getPublic())
				.addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
				.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign)), this.caKeyPair);
		// Encoded once, in the constructor, so caPem() can be used directly as a RootCaProvider, whose signature throws nothing.
		this.caDer = this.caCert.getEncoded();
		this.caPem = pem("CERTIFICATE", this.caDer).getBytes(StandardCharsets.UTF_8);
	}

	/** What the client is configured to trust, as a {@code RootCaProvider} would supply it. */
	public byte[] caPem() {
		return this.caPem.clone();
	}

	/** The same certificate as DER, for the tail of an issued chain. */
	public byte[] caDer() {
		return this.caDer.clone();
	}

	/** A copy of the certificate swa-server 1.1.3 actually presents: two SANs and an empty subject DN, neither SAN naming the loopback address the tests dial. */
	public Issued serverCertificate(String trustDomain) throws Exception {
		return serverCertificate(trustDomain, "spiffe://" + trustDomain + "/server");
	}

	/** The same, with the server's SPIFFE ID chosen — for the test that moves it. */
	public Issued serverCertificate(String trustDomain, String spiffeId) throws Exception {
		KeyPair keys = keyPair();
		X509Certificate cert = sign(
				certificateBuilder(new X500Name(CA_DN), new X500Name("CN=server." + trustDomain), keys.getPublic())
						.addExtension(Extension.subjectAlternativeName, false,
								new GeneralNames(new GeneralName[] {
										new GeneralName(GeneralName.dNSName, "server." + trustDomain),
										new GeneralName(GeneralName.uniformResourceIdentifier, spiffeId) })),
				this.caKeyPair);
		return new Issued(pem("CERTIFICATE", cert.getEncoded()), pem("PRIVATE KEY", keys.getPrivate().getEncoded()));
	}

	private volatile java.time.Duration leafTtl;

	/** Issue leaves valid from now for ttl instead of the fixed ten-year window, to exercise renewal. */
	public void leafTtl(java.time.Duration ttl) {
		this.leafTtl = ttl;
	}

	/** Signs a CSR into an SVID leaf carrying the SPIFFE ID in its URI SAN, as the real server does. */
	public byte[] signCsr(byte[] csrDer, String spiffeId) throws Exception {
		JcaPKCS10CertificationRequest csr = new JcaPKCS10CertificationRequest(csrDer);
		PublicKey publicKey = csr.getPublicKey();
		JcaX509v3CertificateBuilder builder = this.leafTtl == null
				? certificateBuilder(new X500Name(CA_DN), csr.getSubject(), publicKey)
				: new JcaX509v3CertificateBuilder(new X500Name(CA_DN), BigInteger.valueOf(System.nanoTime()),
						new Date(System.currentTimeMillis() - 60_000), new Date(System.currentTimeMillis() + this.leafTtl.toMillis()),
						csr.getSubject(), publicKey);
		return sign(builder
				.addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
				.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment))
				.addExtension(Extension.subjectAlternativeName, false,
						new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, spiffeId))),
				this.caKeyPair).getEncoded();
	}

	/** Round-trips PEM back into a certificate, so tests can assert on what was produced. */
	public static X509Certificate parse(String pem) throws Exception {
		return (X509Certificate) CertificateFactory.getInstance("X.509")
				.generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
	}

	private static KeyPair keyPair() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		return generator.generateKeyPair();
	}

	private static JcaX509v3CertificateBuilder certificateBuilder(X500Name issuer, X500Name subject,
			PublicKey publicKey) {
		// A fixed epoch rather than "now", so a validity window can never be the reason a test is flaky.
		long epoch = 1_700_000_000_000L;
		return new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(epoch), new Date(epoch - 86_400_000L),
				new Date(epoch + 3_650L * 86_400_000L), subject, publicKey);
	}

	private static X509Certificate sign(X509v3CertificateBuilder builder, KeyPair signer) throws Exception {
		ContentSigner contentSigner = new JcaContentSignerBuilder("SHA256withECDSA").build(signer.getPrivate());
		return new JcaX509CertificateConverter().getCertificate(builder.build(contentSigner));
	}

	private static String pem(String label, byte[] der) {
		String body = Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(der);
		return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n";
	}

	public record Issued(String certPem, String keyPem) {
	}
}
