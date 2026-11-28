package io.github.springbootspiffe.autoconfigure.jwt;

import java.net.URI;
import java.util.Map;

/**
 * Picks the JWT-SVID audience for an outbound call: explicit request attribute, then the per-host map, then the default.
 *
 * @author bnasslahsen
 */
public final class SpiffeJwtAudienceResolver {

	/** Request attribute (RestClient .attribute(...), WebClient .attribute(...)) naming the audience for one call. */
	public static final String AUDIENCE_ATTRIBUTE = SpiffeJwtAudienceResolver.class.getName() + ".audience";

	private final String defaultAudience;

	private final Map<String, String> byHost;

	public SpiffeJwtAudienceResolver(String defaultAudience, Map<String, String> byHost) {
		this.defaultAudience = defaultAudience;
		this.byHost = Map.copyOf(byHost);
	}

	public String resolve(URI uri, Object attribute) {
		if (attribute instanceof String explicit && !explicit.isBlank()) {
			return explicit;
		}
		if (uri != null && uri.getHost() != null) {
			String byHostAndPort = this.byHost.get(uri.getHost() + ":" + uri.getPort());
			if (byHostAndPort != null) {
				return byHostAndPort;
			}
			String host = this.byHost.get(uri.getHost());
			if (host != null) {
				return host;
			}
		}
		return (this.defaultAudience == null || this.defaultAudience.isBlank()) ? null : this.defaultAudience;
	}
}
