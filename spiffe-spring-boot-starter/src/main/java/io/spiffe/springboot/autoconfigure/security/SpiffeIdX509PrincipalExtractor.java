package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.springboot.core.tls.SpiffeCertificates;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

import java.security.cert.X509Certificate;

/**
 * Makes the SPIFFE ID in the URI SAN the principal name, for http.x509(x -> x.x509PrincipalExtractor(...)).
 * <p>
 * The principal is the string form of the SPIFFE ID read from the client certificate's single {@code spiffe://} URI
 * SAN. A certificate that does not carry exactly one valid {@code spiffe://} URI SAN is rejected with a
 * {@link BadCredentialsException}. This extractor does not verify the certificate chain: that is left to the TLS
 * layer.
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
