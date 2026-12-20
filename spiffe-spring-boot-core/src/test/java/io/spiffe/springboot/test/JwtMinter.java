package io.spiffe.springboot.test;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.spiffeid.TrustDomain;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * Signs JWT-SVIDs for one trust domain and publishes the matching JWKS, optionally leaving out iat, which RFC 7519 makes optional.
 *
 * @author bnasslahsen
 */
public final class JwtMinter {

    private final TrustDomain trustDomain;

    private final ECKey key;

    public JwtMinter(String trustDomain) {
        try {
            this.trustDomain = TrustDomain.parse(trustDomain);
            this.key = new ECKeyGenerator(Curve.P_256).keyID(UUID.randomUUID().toString()).generate();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public String mint(String subject, List<String> audiences, Duration ttl) {
        return mint(subject, audiences, Instant.now().plus(ttl), true);
    }

    public String mint(String subject, List<String> audiences, Instant expiresAt, boolean withIssuedAt) {
        try {
            JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder().subject(subject).audience(audiences)
                    .expirationTime(Date.from(expiresAt));
            if (withIssuedAt) {
                claims.issueTime(Date.from(Instant.now()));
            }
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(this.key.getKeyID())
                    .type(JOSEObjectType.JWT).build(), claims.build());
            jwt.sign(new ECDSASigner(this.key));
            return jwt.serialize();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public String jwksJson() {
        return new JWKSet(this.key.toPublicJWK()).toString();
    }

    public JwtBundle bundle() {
        try {
            return JwtBundle.parse(this.trustDomain, jwksJson().getBytes());
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
