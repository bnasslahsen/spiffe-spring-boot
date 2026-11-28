package io.github.springbootspiffe.swa.agentless.exchange.trust;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.github.springbootspiffe.swa.agentless.exchange.SwaIdentityException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The trust decision, away from a socket: which issuer, and which identity.
 *
 * @author bnasslahsen
 */
class SpiffeTrustTest {

	private static final String TRUST_DOMAIN = "askben.test";

	private static final String SERVER_ID = "spiffe://" + TRUST_DOMAIN + "/server";

	@Test
	@DisplayName("the trust domain's CA and the server's SPIFFE ID together are enough")
	void verifiesTheRealShape() throws Exception {
		Ca ca = new Ca();
		X509Certificate leaf = ca.serverLeaf(SERVER_ID);

		assertThatCode(() -> manager(ca, SERVER_ID).checkServerTrusted(new X509Certificate[] { leaf }, "ECDHE"))
				.doesNotThrowAnyException();
	}

	@Test
	@DisplayName("a different SPIFFE ID from the same CA is refused")
	void refusesTheWrongIdentity() throws Exception {
		// The case an authority override cannot see: same CA, same trust domain, a certificate that verifies perfectly for the wrong component.
		Ca ca = new Ca();
		X509Certificate other = ca.serverLeaf("spiffe://" + TRUST_DOMAIN + "/not-the-server");

		assertThatThrownBy(() -> manager(ca, SERVER_ID).checkServerTrusted(new X509Certificate[] { other }, "ECDHE"))
				.isInstanceOf(java.security.cert.CertificateException.class);
	}

	@Test
	@DisplayName("a leaf with no SPIFFE ID at all is refused")
	void refusesACertificateWithNoUriSan() throws Exception {
		// What a certificate issued for a hostname looks like from in here: nothing to check.
		Ca ca = new Ca();
		X509Certificate hostnameOnly = ca.leaf(new GeneralNames(
				new GeneralName(GeneralName.dNSName, "server." + TRUST_DOMAIN)));

		assertThatThrownBy(
				() -> manager(ca, SERVER_ID).checkServerTrusted(new X509Certificate[] { hostnameOnly }, "ECDHE"))
				.isInstanceOf(java.security.cert.CertificateException.class);
	}

	@Test
	@DisplayName("a correct identity signed by the wrong CA is refused")
	void refusesTheWrongIssuer() throws Exception {
		// The other half. Verifying the SPIFFE ID and not the chain would accept anything self-signed.
		X509Certificate impostor = new Ca().serverLeaf(SERVER_ID);

		assertThatThrownBy(() -> manager(new Ca(), SERVER_ID)
				.checkServerTrusted(new X509Certificate[] { impostor }, "ECDHE"))
				.isInstanceOf(java.security.cert.CertificateException.class);
	}

	@Test
	@DisplayName("the JDK's own anchors are not in the trust store")
	void publicCasAreNotTrusted() throws Exception {
		Ca ca = new Ca();

		// Only one issuer can name an identity inside a trust domain; unioning in the JDK's cacerts would accept a public CA's certificate too.
		assertThat(manager(ca, SERVER_ID).getAcceptedIssuers()).hasSize(1);
	}

	@Test
	@DisplayName("no bundle names the missing setting rather than failing a handshake")
	void aMissingBundleIsRefusedUpFront() {
		assertThatThrownBy(() -> SpiffeTrust.trustManagers(TRUST_DOMAIN, SERVER_ID, null))
				.isInstanceOf(SwaIdentityException.class)
				.hasMessageContaining("no CA bundle")
				.hasMessageContaining(TRUST_DOMAIN);
		assertThatThrownBy(() -> SpiffeTrust.trustManagers(TRUST_DOMAIN, SERVER_ID, new byte[0]))
				.isInstanceOf(SwaIdentityException.class)
				.hasMessageContaining("no CA bundle");
	}

	@Test
	@DisplayName("a bundle that is not a bundle says so, with its size")
	void garbageIsRefusedUpFront() {
		// A configured endpoint answering with an error page has the same effect as no configuration.
		assertThatThrownBy(() -> SpiffeTrust.trustManagers(TRUST_DOMAIN, SERVER_ID,
				"<html>404</html>".getBytes(StandardCharsets.UTF_8))).isInstanceOf(SwaIdentityException.class)
				.hasMessageContaining("16 bytes");
	}

	@Test
	@DisplayName("this trust manager verifies servers, and refuses to pretend otherwise for clients")
	void clientChecksAreRefused() throws Exception {
		Ca ca = new Ca();
		X509Certificate leaf = ca.serverLeaf(SERVER_ID);

		assertThatThrownBy(() -> manager(ca, SERVER_ID).checkClientTrusted(new X509Certificate[] { leaf }, "ECDHE"))
				.isInstanceOf(java.security.cert.CertificateException.class)
				.hasMessageContaining("servers only");
	}

	private static X509ExtendedTrustManager manager(Ca ca, String serverId) throws Exception {
		TrustManager[] managers = SpiffeTrust.trustManagers(TRUST_DOMAIN, serverId, ca.pem());
		assertThat(managers).hasSize(1);
		return (X509ExtendedTrustManager) managers[0];
	}

	/** A throwaway CA issuing leaves in {@link #TRUST_DOMAIN}, with SANs chosen per test. */
	private static final class Ca {

		private static final String DN = "CN=swa-test-ca";

		private final KeyPair keys = keyPair();

		private final X509Certificate cert;

		private Ca() throws Exception {
			X500Name subject = new X500Name(DN);
			this.cert = new JcaX509CertificateConverter()
					.getCertificate(builder(subject, subject, this.keys.getPublic())
							.addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
							.build(new JcaContentSignerBuilder("SHA256withECDSA").build(this.keys.getPrivate())));
		}

		private byte[] pem() throws Exception {
			String body = Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(this.cert.getEncoded());
			return ("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n")
					.getBytes(StandardCharsets.UTF_8);
		}

		/** The shape the real server presents: both SANs. */
		private X509Certificate serverLeaf(String spiffeId) throws Exception {
			return leaf(sans(spiffeId));
		}

		private X509Certificate leaf(GeneralNames sans) throws Exception {
			return sign(new X500Name(DN), this.keys, sans);
		}

		/** A subordinate CA, so the leaf's issuer is not the certificate in the bundle. */
		private Signed intermediate() throws Exception {
			KeyPair subKeys = keyPair();
			X500Name subject = new X500Name("CN=swa-test-intermediate");
			X509Certificate sub = new JcaX509CertificateConverter()
					.getCertificate(builder(new X500Name(DN), subject, subKeys.getPublic())
							.addExtension(Extension.basicConstraints, true, new BasicConstraints(0))
							.build(new JcaContentSignerBuilder("SHA256withECDSA").build(this.keys.getPrivate())));
			return new Signed(sub, subKeys, subject);
		}

		private static GeneralNames sans(String spiffeId) {
			return new GeneralNames(new GeneralName[] {
					new GeneralName(GeneralName.dNSName, "server." + TRUST_DOMAIN),
					new GeneralName(GeneralName.uniformResourceIdentifier, spiffeId) });
		}

		private static X509Certificate sign(X500Name issuer, KeyPair issuerKeys, GeneralNames sans) throws Exception {
			return new JcaX509CertificateConverter().getCertificate(
					builder(issuer, new X500Name("CN=server." + TRUST_DOMAIN), keyPair().getPublic())
							.addExtension(Extension.subjectAlternativeName, false, sans)
							.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKeys.getPrivate())));
		}

		/** An issuer that is itself issued — the intermediate, with what it needs to sign. */
		record Signed(X509Certificate cert, KeyPair keys, X500Name subject) {

			X509Certificate issueServerLeaf(String spiffeId) throws Exception {
				return sign(this.subject, this.keys, sans(spiffeId));
			}
		}

		private static JcaX509v3CertificateBuilder builder(X500Name issuer, X500Name subject,
				java.security.PublicKey publicKey) {
			// A fixed window rather than "now", so a validity period can never be the reason a test is flaky.
			long epoch = 1_700_000_000_000L;
			return new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(epoch), new Date(epoch - 86_400_000L),
					new Date(epoch + 7_300L * 86_400_000L), subject, publicKey);
		}

		private static KeyPair keyPair() {
			try {
				KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
				generator.initialize(new ECGenParameterSpec("secp256r1"));
				return generator.generateKeyPair();
			}
			catch (Exception ex) {
				throw new IllegalStateException(ex);
			}
		}
	}

	@Test
	@DisplayName("a chain arriving as an empty array is not a silent pass")
	void emptyChainIsRefused() throws Exception {
		Ca ca = new Ca();

		assertThatThrownBy(() -> manager(ca, SERVER_ID).checkServerTrusted(new X509Certificate[0], "ECDHE"))
				.isInstanceOf(java.security.cert.CertificateException.class)
				.hasMessageContaining("no certificate");
		assertThatThrownBy(() -> manager(ca, SERVER_ID).checkServerTrusted(null, "ECDHE"))
				.isInstanceOf(java.security.cert.CertificateException.class);
	}

	@Test
	@DisplayName("an intermediate between the leaf and the bundle's root is verified through, and is required")
	void verifiesThroughAnIntermediate() throws Exception {
		// The whole chain has to reach the validator; the second assertion catches an implementation passing only chain[0].
		Ca root = new Ca();
		Ca.Signed intermediate = root.intermediate();
		X509Certificate leaf = intermediate.issueServerLeaf(SERVER_ID);

		assertThatCode(() -> manager(root, SERVER_ID)
				.checkServerTrusted(new X509Certificate[] { leaf, intermediate.cert() }, "ECDHE"))
				.doesNotThrowAnyException();

		assertThatThrownBy(() -> manager(root, SERVER_ID).checkServerTrusted(new X509Certificate[] { leaf }, "ECDHE"))
				.isInstanceOf(java.security.cert.CertificateException.class);
	}
}
