package io.spiffe.springboot.autoconfigure.jwt;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import reactor.core.publisher.Mono;

/**
 * The reactive counterpart of {@link SpiffeRoutingJwtDecoder}: JWT-SVIDs go to the SPIFFE decoder, every other token
 * to the application's existing {@link ReactiveJwtDecoder}, with no fallback between them.
 *
 * @author bnasslahsen
 */
public class SpiffeRoutingReactiveJwtDecoder implements ReactiveJwtDecoder {

    private final ReactiveJwtDecoder spiffe;

    private final ReactiveJwtDecoder other;

    /**
     * Creates a decoder that routes between the two given ones.
     *
     * @param spiffe the decoder for JWT-SVIDs
     * @param other  the decoder for every other token
     */
    public SpiffeRoutingReactiveJwtDecoder(ReactiveJwtDecoder spiffe, ReactiveJwtDecoder other) {
        this.spiffe = spiffe;
        this.other = other;
    }

    @Override
    public Mono<Jwt> decode(String token) {
        return Mono.defer(() -> SpiffeJwtRouting.claimsToBeJwtSvid(token) ? this.spiffe.decode(token)
                : this.other.decode(token));
    }
}
