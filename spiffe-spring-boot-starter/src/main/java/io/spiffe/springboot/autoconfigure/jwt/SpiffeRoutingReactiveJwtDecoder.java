package io.spiffe.springboot.autoconfigure.jwt;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import reactor.core.publisher.Mono;

/**
 * The reactive {@link SpiffeRoutingJwtDecoder}.
 *
 * @author bnasslahsen
 */
final class SpiffeRoutingReactiveJwtDecoder implements ReactiveJwtDecoder {

    private final ReactiveJwtDecoder spiffe;

    private final ReactiveJwtDecoder other;

    SpiffeRoutingReactiveJwtDecoder(ReactiveJwtDecoder spiffe, ReactiveJwtDecoder other) {
        this.spiffe = spiffe;
        this.other = other;
    }

    @Override
    public Mono<Jwt> decode(String token) {
        return Mono.defer(() -> SpiffeJwtRouting.claimsToBeJwtSvid(token) ? this.spiffe.decode(token)
                : this.other.decode(token));
    }
}
