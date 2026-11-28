package io.github.springbootspiffe.swa.agentless.exchange;

import java.io.IOException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

/**
 * An ephemeral key pair and the DER-encoded PKCS#10 request that asks the trust domain to certify it.
 *
 * @author bnasslahsen
 */
record Csr(byte[] der, PrivateKey privateKey) {

	private static final String SUBJECT = "CN=swa-sdk";

	static Csr generate() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp256r1"));
			KeyPair pair = generator.generateKeyPair();

			// Bouncy Castle rather than the JDK: the JDK has no exported PKCS#10 builder accessible from a named module.
			ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate());
			PKCS10CertificationRequest request = new JcaPKCS10CertificationRequestBuilder(new X500Name(SUBJECT),
					pair.getPublic()).build(signer);

			return new Csr(request.getEncoded(), pair.getPrivate());
		}
		catch (IOException | OperatorCreationException | java.security.GeneralSecurityException ex) {
			throw new SwaIdentityException("cannot generate the ephemeral key pair and CSR", ex);
		}
	}
}
