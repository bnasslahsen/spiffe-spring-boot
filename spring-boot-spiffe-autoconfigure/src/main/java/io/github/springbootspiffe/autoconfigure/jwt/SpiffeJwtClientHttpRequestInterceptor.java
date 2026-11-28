package io.github.springbootspiffe.autoconfigure.jwt;

import java.io.IOException;

import io.github.springbootspiffe.core.SpiffeIdentitySource;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

/**
 * Adds "Authorization: Bearer &lt;JWT-SVID&gt;" for RestClient/RestTemplate calls whose audience can be resolved; leaves others untouched.
 *
 * @author bnasslahsen
 */
public class SpiffeJwtClientHttpRequestInterceptor implements ClientHttpRequestInterceptor {

	private final SpiffeIdentitySource source;

	private final SpiffeJwtAudienceResolver audiences;

	public SpiffeJwtClientHttpRequestInterceptor(SpiffeIdentitySource source, SpiffeJwtAudienceResolver audiences) {
		this.source = source;
		this.audiences = audiences;
	}

	@Override
	public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
			throws IOException {
		String audience = this.audiences.resolve(request.getURI(),
				request.getAttributes().get(SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE));
		if (audience != null && !request.getHeaders().containsHeader(HttpHeaders.AUTHORIZATION)) {
			request.getHeaders().setBearerAuth(this.source.fetchJwtSvid(audience).getToken());
		}
		return execution.execute(request, body);
	}
}
