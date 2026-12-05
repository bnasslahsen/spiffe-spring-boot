package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;

/**
 * Adds "Authorization: Bearer &lt;JWT-SVID&gt;" for RestClient/RestTemplate calls whose audience can be resolved;
 * leaves others untouched.
 * <p>
 * The audience comes from {@link SpiffeJwtAudienceResolver}. A request that already carries an {@code Authorization}
 * header is sent as is. The JWT-SVID is fetched synchronously from the {@link SpiffeIdentitySource} (usually from its
 * cache); if that fetch fails, its exception propagates and the request is not sent.
 *
 * @author bnasslahsen
 */
public class SpiffeJwtClientHttpRequestInterceptor implements ClientHttpRequestInterceptor {

    private final SpiffeIdentitySource source;

    private final SpiffeJwtAudienceResolver audiences;

    /**
     * Creates an interceptor that fetches JWT-SVIDs from the given source.
     *
     * @param source    the identity source issuing JWT-SVIDs
     * @param audiences the resolver picking the audience of each request
     */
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
