package io.spiffe.springboot.autoconfigure.jwt;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * The reactive counterpart of {@link SpiffeJwtDecoder}: the same validation, run on the bounded-elastic scheduler
 * because it may block on the identity source.
 *
 * @author bnasslahsen
 */
public class SpiffeReactiveJwtDecoder implements ReactiveJwtDecoder {

    private final SpiffeJwtDecoder decoder;

    /**
     * Creates a reactive decoder on top of a blocking one.
     *
     * @param decoder the JWT-SVID decoder to delegate to
     */
    public SpiffeReactiveJwtDecoder(SpiffeJwtDecoder decoder) {
        this.decoder = decoder;
    }

    @Override
    public Mono<Jwt> decode(String token) {
        return Mono.fromCallable(() -> this.decoder.decode(token)).subscribeOn(Schedulers.boundedElastic());
    }
}
