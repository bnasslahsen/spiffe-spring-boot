package io.spiffe.springboot.core.workloadapi.internal;

import com.google.protobuf.ByteString;
import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.workloadapi.grpc.Workload;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.x509svid.X509Svid;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Turns Workload API protobuf responses into java-spiffe model objects, validating as it goes.
 * <p>
 * Every method fails closed: a response that cannot be fully converted raises an exception rather than producing a
 * partial result.
 *
 * @author bnasslahsen
 */
public final class WorkloadApiConversions {

    private WorkloadApiConversions() {
    }

    /**
     * Picks the SVID whose hint matches, or the first one (the agent's default) when no hint is configured.
     * <p>
     * The chosen SVID's certificate chain and key are parsed, and the SPIFFE ID reported in the response must equal the
     * one in the certificate. The resulting bundle set holds the bundle of the SVID's own trust domain plus every
     * federated bundle of another trust domain; a federated entry for the own trust domain is ignored. The chain is not
     * verified against the bundle here.
     *
     * @param response the X.509 SVID response
     * @param hint     the hint of the SVID to pick; null or blank to pick the first one
     * @return a snapshot of the chosen SVID and bundles, timestamped now
     * @throws SpiffeIdentityException  if the response has no SVID, no SVID has the given hint, the SVID or a bundle
     *                                  does not parse, or the reported SPIFFE ID differs from the certificate's
     * @throws RuntimeException         if a federated bundle key is not a valid trust domain: the
     *                                  {@code IllegalArgumentException} or {@code InvalidSpiffeIdException} thrown by
     *                                  {@code TrustDomain.parse} is not wrapped
     */
    public static X509Snapshot toSnapshot(Workload.X509SVIDResponse response, String hint) {
        if (response.getSvidsCount() == 0) {
            throw new SpiffeIdentityException("Workload API returned no X.509 SVID for this workload");
        }
        Workload.X509SVID chosen = response.getSvids(0);
        if (hint != null && !hint.isBlank()) {
            chosen = response.getSvidsList().stream()
                    .filter(s -> hint.equals(s.getHint()))
                    .findFirst()
                    .orElseThrow(() -> new SpiffeIdentityException("no X.509 SVID with hint \"" + hint + "\""));
        }
        X509Svid svid;
        try {
            svid = X509Svid.parseRaw(chosen.getX509Svid().toByteArray(), chosen.getX509SvidKey().toByteArray(),
                    chosen.getHint());
        } catch (Exception ex) {
            throw new SpiffeIdentityException("Workload API returned an X.509 SVID that does not parse", ex);
        }
        if (!svid.getSpiffeId().toString().equals(chosen.getSpiffeId().trim())) {
            throw new SpiffeIdentityException("SPIFFE ID in the response (" + chosen.getSpiffeId()
                    + ") differs from the one in the certificate (" + svid.getSpiffeId() + ")");
        }
        List<X509Bundle> bundles = new ArrayList<>();
        TrustDomain own = SpiffeId.parse(chosen.getSpiffeId()).getTrustDomain();
        bundles.add(x509Bundle(own, chosen.getBundle()));
        for (Map.Entry<String, ByteString> federated : response.getFederatedBundlesMap().entrySet()) {
            TrustDomain td = TrustDomain.parse(federated.getKey());
            if (!td.equals(own)) {
                bundles.add(x509Bundle(td, federated.getValue()));
            }
        }
        return new X509Snapshot(svid, X509BundleSet.of(bundles), Instant.now());
    }

    /**
     * Converts a JWT bundles response into a bundle set, one bundle per trust domain key.
     *
     * @param response the JWT bundles response
     * @return the JWT bundle set; empty if the response holds no bundle
     * @throws SpiffeIdentityException if a trust domain key or a bundle does not parse
     */
    public static JwtBundleSet toJwtBundles(Workload.JWTBundlesResponse response) {
        List<JwtBundle> bundles = new ArrayList<>();
        for (Map.Entry<String, ByteString> entry : response.getBundlesMap().entrySet()) {
            try {
                bundles.add(JwtBundle.parse(TrustDomain.parse(entry.getKey()), entry.getValue().toByteArray()));
            } catch (Exception ex) {
                throw new SpiffeIdentityException("Workload API returned a JWT bundle for " + entry.getKey()
                        + " that does not parse", ex);
            }
        }
        return JwtBundleSet.of(bundles);
    }

    /**
     * Parses the first JWT-SVID of a response.
     * <p>
     * The signature is not verified, since the token comes straight from the Workload API, but the expiry is checked
     * and the {@code aud} claim must contain every requested audience.
     *
     * @param response  the JWT-SVID response
     * @param audiences the audiences that were requested
     * @return the parsed JWT-SVID
     * @throws SpiffeIdentityException if the response has no JWT-SVID, or the token does not parse, has expired, or
     *                                 lacks a requested audience
     */
    public static JwtSvid toJwtSvid(Workload.JWTSVIDResponse response, Set<String> audiences) {
        if (response.getSvidsCount() == 0) {
            throw new SpiffeIdentityException("Workload API returned no JWT-SVID for audiences " + audiences);
        }
        try {
            return JwtSvid.parseInsecure(response.getSvids(0).getSvid(), audiences, response.getSvids(0).getHint());
        } catch (Exception ex) {
            throw new SpiffeIdentityException("Workload API returned a JWT-SVID that does not parse", ex);
        }
    }

    private static X509Bundle x509Bundle(TrustDomain td, ByteString der) {
        try {
            return X509Bundle.parse(td, der.toByteArray());
        } catch (Exception ex) {
            throw new SpiffeIdentityException("Workload API returned an X.509 bundle for " + td + " that does not parse", ex);
        }
    }
}
