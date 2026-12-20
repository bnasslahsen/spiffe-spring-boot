package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.springboot.core.AbstractSpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.x509svid.X509Svid;

import java.time.Duration;
import java.time.Instant;

/**
 * A caller's identity in the test JVM: an X.509-SVID minted by the SPIRE server, trusting the server's bundle.
 */
final class SpireMintedIdentity extends AbstractSpiffeIdentitySource {

    SpireMintedIdentity(X509Svid svid, X509BundleSet bundles) {
        super(Duration.ofSeconds(30));
        publishX509(new X509Snapshot(svid, bundles, Instant.now()));
    }

    @Override
    protected JwtSvid doFetchJwtSvid(String audience, String... extraAudiences) {
        throw new UnsupportedOperationException("mint JWT-SVIDs with SpireEnvironment.mintJwt");
    }

    @Override
    public String sourceType() {
        return "minted";
    }

    @Override
    public void close() {
        shutdownNotifier();
    }
}
