package io.spiffe.springboot.core.tls;

import io.spiffe.spiffeid.SpiffeId;

import java.security.cert.CertificateException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * Reads the SPIFFE ID out of a certificate's single URI SAN, as the X.509-SVID spec requires.
 * <p>
 * Only URI SANs with the {@code spiffe://} scheme are considered; other URI SANs are ignored. These helpers extract the
 * ID only: they do not verify the certificate chain or any other part of the X.509-SVID profile.
 *
 * @author bnasslahsen
 */
public final class SpiffeCertificates {

    private static final int URI_SAN = 6;

    private SpiffeCertificates() {
    }

    /**
     * Returns the SPIFFE ID of a certificate, if it carries exactly one valid one.
     *
     * @param certificate the certificate to inspect; must not be null
     * @return the SPIFFE ID, or an empty {@link Optional} in every case where {@link #requireSpiffeId(X509Certificate)}
     *         throws {@link CertificateException}
     */
    public static Optional<SpiffeId> spiffeId(X509Certificate certificate) {
        try {
            return Optional.of(requireSpiffeId(certificate));
        } catch (CertificateException ignored) {
            return Optional.empty();
        }
    }

    /**
     * Returns the SPIFFE ID held in the certificate's single {@code spiffe://} URI SAN.
     *
     * @param certificate the certificate to inspect; must not be null
     * @return the parsed SPIFFE ID
     * @throws CertificateException if the subject alternative names cannot be read, the certificate has none, it does
     *                              not carry exactly one {@code spiffe://} URI SAN, or that URI is not a valid SPIFFE
     *                              ID
     */
    public static SpiffeId requireSpiffeId(X509Certificate certificate) throws CertificateException {
        Collection<List<?>> sans;
        try {
            sans = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException ex) {
            throw new CertificateException("cannot read subject alternative names", ex);
        }
        if (sans == null) {
            throw new CertificateException("certificate has no URI SAN, so it is not an X.509-SVID");
        }
        List<String> uris = sans.stream()
                .filter(san -> san.size() == 2 && Integer.valueOf(URI_SAN).equals(san.get(0)))
                .map(san -> String.valueOf(san.get(1)))
                .filter(uri -> uri.startsWith("spiffe://"))
                .toList();
        if (uris.size() != 1) {
            throw new CertificateException("an X.509-SVID carries exactly one spiffe:// URI SAN, found " + uris.size());
        }
        try {
            return SpiffeId.parse(uris.get(0));
        } catch (RuntimeException ex) {
            throw new CertificateException("invalid SPIFFE ID in URI SAN: " + uris.get(0), ex);
        }
    }
}
