package io.spiffe.springboot.autoconfigure.jwt.internal;

import org.springframework.security.oauth2.jwt.Jwt;

/**
 * A {@link Jwt} that {@code SpiffeJwtDecoder} validated as a JWT-SVID, so authorization can tell it from other tokens.
 * <p>
 * Not API: only the starter's decoder creates it, and the authorization managers check for it.
 *
 * @author bnasslahsen
 */
public final class SpiffeJwtSvid extends Jwt {

    private static final long serialVersionUID = 1L;

    /**
     * Wraps a decoded JWT-SVID.
     *
     * @param jwt the token the decoder built from a validated JWT-SVID
     */
    public SpiffeJwtSvid(Jwt jwt) {
        super(jwt.getTokenValue(), jwt.getIssuedAt(), jwt.getExpiresAt(), jwt.getHeaders(), jwt.getClaims());
    }
}
