package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import org.springframework.http.HttpHeaders;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * WebClient twin of SpiffeJwtClientHttpRequestInterceptor.
 * <p>
 * Adds {@code Authorization: Bearer <JWT-SVID>} to requests whose audience {@link SpiffeJwtAudienceResolver} resolves
 * and that carry no {@code Authorization} header yet; other requests pass through untouched. A cached JWT-SVID is used
 * on the subscribing thread; otherwise it is fetched on the bounded-elastic scheduler, since a cache miss is a blocking
 * call to the identity source. If the fetch fails, the returned {@link Mono} errors and the request is not sent.
 *
 * @author bnasslahsen
 */
public class SpiffeJwtExchangeFilterFunction implements ExchangeFilterFunction {

    private final SpiffeIdentitySource source;

    private final SpiffeJwtAudienceResolver audiences;

    /**
     * Creates a filter that fetches JWT-SVIDs from the given source.
     *
     * @param source    the identity source issuing JWT-SVIDs
     * @param audiences the resolver picking the audience of each request
     */
    public SpiffeJwtExchangeFilterFunction(SpiffeIdentitySource source, SpiffeJwtAudienceResolver audiences) {
        this.source = source;
        this.audiences = audiences;
    }

    @Override
    public Mono<ClientResponse> filter(ClientRequest request, ExchangeFunction next) {
        String audience = this.audiences.resolve(request.url(),
                request.attribute(SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE).orElse(null));
        if (audience == null || request.headers().containsHeader(HttpHeaders.AUTHORIZATION)) {
            return next.exchange(request);
        }
        // A cached token needs no thread hop; only a miss, which is a blocking gRPC call, goes to bounded-elastic.
        Mono<String> bearer = Mono.defer(() -> this.source.cachedJwtSvid(audience).map(svid -> Mono.just(svid.getToken()))
                .orElseGet(() -> Mono.fromCallable(() -> this.source.fetchJwtSvid(audience).getToken())
                        .subscribeOn(Schedulers.boundedElastic())));
        return bearer.flatMap(token -> next.exchange(ClientRequest.from(request).headers(h -> h.setBearerAuth(token)).build()));
    }
}
