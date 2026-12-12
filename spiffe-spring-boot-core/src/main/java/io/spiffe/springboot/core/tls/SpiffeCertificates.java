package io.spiffe.springboot.core.tls;

import io.spiffe.internal.CertificateUtils;
import io.spiffe.spiffeid.SpiffeId;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Optional;

/**
 * Reads the SPIFFE ID out of a certificate's single URI SAN, as the X.509-SVID spec requires.
 * <p>
 * Only URI SANs with the {@code spiffe://} scheme are considered; other URI SANs are ignored. These helpers extract the
 * ID only: they do not verify the certificate chain or any other part of the X.509-SVID profile.
 * <p>
 * The ID is read by java-spiffe's own {@link CertificateUtils#getSpiffeId}, the method its
 * {@link io.spiffe.provider.SpiffeTrustManager} uses, so the ID seen here is always the one the TLS layer verified.
 *
 * @author bnasslahsen
 */
public final class SpiffeCertificates {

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
        return CertificateUtils.getSpiffeId(certificate);
    }
}
