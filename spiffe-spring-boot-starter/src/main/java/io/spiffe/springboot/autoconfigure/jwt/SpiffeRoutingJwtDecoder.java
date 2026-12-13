package io.spiffe.springboot.autoconfigure.jwt;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

/**
 * Sends a token whose {@code sub} is a SPIFFE ID to the SPIFFE decoder and any other to the other one, never both.
 *
 * @author bnasslahsen
 */
final class SpiffeRoutingJwtDecoder implements JwtDecoder {

    private final JwtDecoder spiffe;

    private final JwtDecoder other;

    SpiffeRoutingJwtDecoder(JwtDecoder spiffe, JwtDecoder other) {
        this.spiffe = spiffe;
        this.other = other;
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        return SpiffeJwtRouting.claimsToBeJwtSvid(token) ? this.spiffe.decode(token) : this.other.decode(token);
    }
}
