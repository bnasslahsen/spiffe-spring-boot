package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.jwt.SpiffeJwtDecoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * The reactive {@link SpiffeJwtDecoder}, run on the bounded-elastic scheduler because it may block on the source.
 *
 * @author bnasslahsen
 */
final class SpiffeReactiveJwtDecoder implements ReactiveJwtDecoder {

    private final SpiffeJwtDecoder decoder;

    SpiffeReactiveJwtDecoder(SpiffeJwtDecoder decoder) {
        this.decoder = decoder;
    }

    @Override
    public Mono<Jwt> decode(String token) {
        return Mono.fromCallable(() -> this.decoder.decode(token)).subscribeOn(Schedulers.boundedElastic());
    }
}
