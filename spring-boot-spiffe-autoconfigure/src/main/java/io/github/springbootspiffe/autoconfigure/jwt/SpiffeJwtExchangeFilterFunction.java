package io.github.springbootspiffe.autoconfigure.jwt;

import io.github.springbootspiffe.core.SpiffeIdentitySource;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import org.springframework.http.HttpHeaders;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.ExchangeFunction;

/**
 * WebClient twin of SpiffeJwtClientHttpRequestInterceptor.
 *
 * @author bnasslahsen
 */
public class SpiffeJwtExchangeFilterFunction implements ExchangeFilterFunction {

	private final SpiffeIdentitySource source;

	private final SpiffeJwtAudienceResolver audiences;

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
		// The cache usually answers in memory, but a miss is a blocking gRPC call.
		return Mono.fromCallable(() -> this.source.fetchJwtSvid(audience).getToken())
				.subscribeOn(Schedulers.boundedElastic())
				.flatMap(token -> next.exchange(ClientRequest.from(request).headers(h -> h.setBearerAuth(token)).build()));
	}
}
