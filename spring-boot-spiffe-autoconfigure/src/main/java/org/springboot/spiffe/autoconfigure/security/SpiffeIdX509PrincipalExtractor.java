package org.springboot.spiffe.autoconfigure.security;

import java.security.cert.X509Certificate;

import org.springboot.spiffe.core.tls.SpiffeCertificates;

import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

/**
 * Makes the SPIFFE ID in the URI SAN the principal name, for http.x509(x -> x.x509PrincipalExtractor(...)).
 *
 * @author bnasslahsen
 */
public class SpiffeIdX509PrincipalExtractor implements X509PrincipalExtractor {

	@Override
	public Object extractPrincipal(X509Certificate cert) {
		return SpiffeCertificates.spiffeId(cert)
				.map(Object::toString)
				.orElseThrow(() -> new BadCredentialsException("client certificate is not an X.509-SVID"));
	}
}
