package io.spiffe.springboot.autoconfigure.jwt;

import com.nimbusds.jwt.SignedJWT;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.jwt.SpiffeJwtValidator;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

import java.text.ParseException;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A JwtDecoder that accepts only JWT-SVIDs signed by a trust domain in the live SPIFFE JWT bundles.
 * <p>
 * Validation is delegated to {@link SpiffeJwtValidator}: signature against the current JWT bundles, expiry, audience,
 * then the allowed SPIFFE IDs. A token that fails validation yields a {@link BadJwtException} (an invalid bearer
 * token for Spring Security); a missing JWT bundle set or another identity source failure yields a plain
 * {@link JwtException}. On success, the returned {@link Jwt} carries the token's header and the JWT-SVID claims, with
 * {@link Date} claims converted to {@link java.time.Instant}.
 *
 * @author bnasslahsen
 */
public class SpiffeJwtDecoder implements JwtDecoder {

    private final SpiffeJwtValidator validator;

    /**
     * Creates a decoder that validates tokens with the given validator.
     *
     * @param validator the JWT-SVID validator
     */
    public SpiffeJwtDecoder(SpiffeJwtValidator validator) {
        this.validator = validator;
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        JwtSvid svid;
        try {
            svid = this.validator.validate(token);
        } catch (JwtSvidException ex) {
            throw new BadJwtException("invalid JWT-SVID: " + ex.getMessage(), ex);
        } catch (SpiffeIdentityException ex) {
            throw new JwtException(ex.getMessage(), ex);
        }
        Map<String, Object> headers;
        try {
            headers = SignedJWT.parse(token).getHeader().toJSONObject();
        } catch (ParseException ex) {
            throw new BadJwtException("cannot parse JWT-SVID header", ex);
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        // Dates become Instants for Spring's claim accessors; a missing iat simply stays missing.
        svid.getClaims().forEach((name, value) -> claims.put(name, value instanceof Date date ? date.toInstant() : value));
        return Jwt.withTokenValue(token).headers(h -> h.putAll(headers)).claims(c -> c.putAll(claims)).build();
    }
}
