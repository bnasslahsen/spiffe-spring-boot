package io.spiffe.springboot.core;

import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.workloadapi.JwtSource;

import java.util.List;
import java.util.Objects;

/**
 * The {@link JwtSource} view of a {@link SpiffeIdentitySource}; see {@link SpiffeIdentitySource#asJwtSource()}.
 *
 * @author bnasslahsen
 */
final class IdentityJwtSource implements JwtSource {

    private final SpiffeIdentitySource source;

    IdentityJwtSource(SpiffeIdentitySource source) {
        this.source = Objects.requireNonNull(source, "source");
    }

    @Override
    public JwtSvid fetchJwtSvid(String audience, String... extraAudiences) throws JwtSvidException {
        try {
            return this.source.fetchJwtSvid(audience, extraAudiences);
        } catch (SpiffeIdentityException ex) {
            throw new JwtSvidException(ex.getMessage(), ex);
        }
    }

    @Override
    public JwtSvid fetchJwtSvid(SpiffeId subject, String audience, String... extraAudiences) throws JwtSvidException {
        SpiffeId own = this.source.spiffeId();
        if (!own.equals(subject)) {
            throw new JwtSvidException("this source only issues JWT-SVIDs for " + own + ", not for " + subject);
        }
        return fetchJwtSvid(audience, extraAudiences);
    }

    @Override
    public List<JwtSvid> fetchJwtSvids(String audience, String... extraAudiences) throws JwtSvidException {
        return List.of(fetchJwtSvid(audience, extraAudiences));
    }

    @Override
    public List<JwtSvid> fetchJwtSvids(SpiffeId subject, String audience, String... extraAudiences)
            throws JwtSvidException {
        return List.of(fetchJwtSvid(subject, audience, extraAudiences));
    }

    @Override
    public JwtBundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        return this.source.jwtBundles()
                .orElseThrow(() -> new BundleNotFoundException("no JWT bundles have been received yet"))
                .getBundleForTrustDomain(trustDomain);
    }

    @Override
    public void close() {
        // The identity source owns the connection; closing this view leaves it open.
    }
}
