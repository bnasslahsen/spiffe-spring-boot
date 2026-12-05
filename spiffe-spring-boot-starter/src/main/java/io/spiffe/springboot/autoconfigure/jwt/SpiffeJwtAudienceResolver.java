package io.spiffe.springboot.autoconfigure.jwt;

import java.net.URI;
import java.util.Map;

/**
 * Picks the JWT-SVID audience for an outbound call: explicit request attribute, then the per-host map, then the
 * default.
 * <p>
 * The per-host map is looked up first with {@code host:port}, then with the bare host. The port is the one written in
 * the request URI, so a {@code host:port} key only matches URIs that carry that explicit port (a URI without a port
 * never matches {@code host:443}). When nothing matches, no audience is resolved and callers send no JWT-SVID.
 *
 * @author bnasslahsen
 */
public final class SpiffeJwtAudienceResolver {

    /**
     * Request attribute (RestClient .attribute(...), WebClient .attribute(...)) naming the audience for one call.
     * <p>
     * A non-blank {@link String} value takes precedence over the per-host map and the default audience; any other
     * value is ignored.
     */
    public static final String AUDIENCE_ATTRIBUTE = SpiffeJwtAudienceResolver.class.getName() + ".audience";

    private final String defaultAudience;

    private final Map<String, String> byHost;

    /**
     * Creates a resolver with the given default audience and per-host audiences.
     *
     * @param defaultAudience the audience used when neither the request attribute nor the host map names one;
     *                        {@code null} or blank for none
     * @param byHost          the audience per target host, keyed by bare host or {@code host:port}; copied
     * @throws NullPointerException if {@code byHost} is {@code null} or contains a {@code null} key or value
     */
    public SpiffeJwtAudienceResolver(String defaultAudience, Map<String, String> byHost) {
        this.defaultAudience = defaultAudience;
        this.byHost = Map.copyOf(byHost);
    }

    /**
     * Resolves the audience for one outbound call.
     *
     * @param uri       the request URI, may be {@code null}
     * @param attribute the value of the {@link #AUDIENCE_ATTRIBUTE} request attribute, may be {@code null}
     * @return the explicit attribute if it is a non-blank {@link String}, else the audience mapped to the URI's
     *         {@code host:port} or host, else the default audience, or {@code null} if none applies
     */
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
