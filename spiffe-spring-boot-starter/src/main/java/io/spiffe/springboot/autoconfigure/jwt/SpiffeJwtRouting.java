package io.spiffe.springboot.autoconfigure.jwt;

import java.text.ParseException;

import com.nimbusds.jwt.JWTParser;

/**
 * Decides, before any validation, whether a bearer token claims to be a JWT-SVID.
 * <p>
 * A JWT-SVID's {@code sub} claim is always a SPIFFE ID, so a token is routed to the SPIFFE decoder when its
 * unverified {@code sub} starts with {@code spiffe://}, and to the application's other decoder otherwise. The claim is
 * only used to choose a decoder. The chosen decoder then validates the whole token against its own keys, so a forged
 * {@code sub} gets a token nowhere: it is refused by the decoder it picked.
 *
 * @author bnasslahsen
 */
final class SpiffeJwtRouting {

    private static final String SPIFFE_SCHEME = "spiffe://";

    private SpiffeJwtRouting() {
    }

    /**
     * Returns whether {@code token} is a parseable JWT whose subject is a SPIFFE ID.
     *
     * @param token the bearer token, possibly not a JWT at all
     * @return {@code true} to send it to the SPIFFE decoder; {@code false} for anything else, unparseable tokens included
     */
    static boolean claimsToBeJwtSvid(String token) {
        try {
            String subject = JWTParser.parse(token).getJWTClaimsSet().getSubject();
            return subject != null && subject.regionMatches(true, 0, SPIFFE_SCHEME, 0, SPIFFE_SCHEME.length());
        } catch (ParseException | RuntimeException ex) {
            return false;
        }
    }
}
