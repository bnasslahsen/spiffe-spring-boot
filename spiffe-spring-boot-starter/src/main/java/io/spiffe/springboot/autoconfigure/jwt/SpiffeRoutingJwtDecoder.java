package io.spiffe.springboot.autoconfigure.jwt;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

/**
 * A {@link JwtDecoder} for applications that accept both JWT-SVIDs and the tokens of an identity provider.
 * <p>
 * A token whose {@code sub} is a SPIFFE ID goes to the SPIFFE decoder, any other token to the application's existing
 * decoder. Each token is validated by exactly one of them, in full; there is no fallback from one to the other, so a
 * token that the SPIFFE decoder refuses is not offered to the identity provider's decoder, nor the reverse.
 * <p>
 * The returned {@link Jwt} tells the two kinds apart by its subject: {@code jwt.getSubject().startsWith("spiffe://")}
 * is a workload, anything else is what the other decoder accepts. An authorization rule that should apply to users
 * only, or to workloads only, has to check it.
 *
 * @author bnasslahsen
 */
public class SpiffeRoutingJwtDecoder implements JwtDecoder {

    private final JwtDecoder spiffe;

    private final JwtDecoder other;

    /**
     * Creates a decoder that routes between the two given ones.
     *
     * @param spiffe the decoder for JWT-SVIDs, normally a {@link SpiffeJwtDecoder}
     * @param other  the decoder for every other token
     */
    public SpiffeRoutingJwtDecoder(JwtDecoder spiffe, JwtDecoder other) {
        this.spiffe = spiffe;
        this.other = other;
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        return SpiffeJwtRouting.claimsToBeJwtSvid(token) ? this.spiffe.decode(token) : this.other.decode(token);
    }
}
