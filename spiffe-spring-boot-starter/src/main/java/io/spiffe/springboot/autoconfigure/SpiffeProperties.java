package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Configuration for SPIFFE identity, under the {@code spiffe} prefix.
 * <p>
 * Groups the settings for reaching the Workload API ({@code spiffe.workload-api}), the rotating SSL bundles
 * ({@code spiffe.ssl}), inbound mTLS authorization ({@code spiffe.mtls}), JWT-SVID support ({@code spiffe.jwt}) and
 * actuator health ({@code spiffe.health}). Nested groups are created eagerly and never {@code null}.
 *
 * @author bnasslahsen
 */
@ConfigurationProperties("spiffe")
public class SpiffeProperties {

    /** Master switch for every SPIFFE auto-configuration. */
    private boolean enabled = true;

    private final WorkloadApi workloadApi = new WorkloadApi();

    private final Ssl ssl = new Ssl();

    private final Mtls mtls = new Mtls();

    private final Jwt jwt = new Jwt();

    private final Health health = new Health();

    /**
     * Returns whether the SPIFFE auto-configurations are enabled ({@code spiffe.enabled}); defaults to {@code true}.
     *
     * @return {@code true} if SPIFFE auto-configuration is enabled
     */
    public boolean isEnabled() {
        return this.enabled;
    }

    /**
     * Sets whether the SPIFFE auto-configurations are enabled ({@code spiffe.enabled}).
     *
     * @param enabled {@code true} to enable SPIFFE auto-configuration, {@code false} to disable it
     */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    /**
     * Returns the settings for reaching the Workload API ({@code spiffe.workload-api}).
     *
     * @return the Workload API settings, never {@code null}
     */
    public WorkloadApi getWorkloadApi() {
        return this.workloadApi;
    }

    /**
     * Returns the settings of the SPIFFE SSL bundles ({@code spiffe.ssl}).
     *
     * @return the SSL bundle settings, never {@code null}
     */
    public Ssl getSsl() {
        return this.ssl;
    }

    /**
     * Returns the inbound mTLS authorization settings ({@code spiffe.mtls}).
     *
     * @return the mTLS settings, never {@code null}
     */
    public Mtls getMtls() {
        return this.mtls;
    }

    /**
     * Returns the JWT-SVID settings ({@code spiffe.jwt}).
     *
     * @return the JWT-SVID settings, never {@code null}
     */
    public Jwt getJwt() {
        return this.jwt;
    }

    /**
     * Returns the actuator health settings ({@code spiffe.health}).
     *
     * @return the health settings, never {@code null}
     */
    public Health getHealth() {
        return this.health;
    }

    /**
     * Where and how to reach a node agent's Workload API.
     * <p>
     * Bound from {@code spiffe.workload-api}.
     */
    public static class WorkloadApi {

        /** Socket address (unix:///path or tcp://ip:port); defaults to SPIFFE_ENDPOINT_SOCKET, then the first known socket that exists. */
        private String socket;

        /** How long startup waits for the first X.509 SVID. */
        private Duration initTimeout = Duration.ofSeconds(30);

        /** Pick the SVID with this hint when the agent issues several. */
        private String svidHint;

        /** Paths probed, in order, when neither socket nor SPIFFE_ENDPOINT_SOCKET is set. */
        private List<String> knownSockets = new ArrayList<>(WorkloadApiAddress.KNOWN_SOCKETS);

        /** Upper bound for the reconnect backoff when the agent goes away. */
        private Duration maxBackoff = Duration.ofSeconds(30);

        /**
         * Returns the explicit Workload API socket address ({@code spiffe.workload-api.socket}).
         * <p>
         * Accepts {@code unix:///path}, {@code unix:/path}, a bare absolute {@code /path} or {@code tcp://ip:port}.
         * When unset, {@code SPIFFE_ENDPOINT_SOCKET} is used, then the first of {@link #getKnownSockets()} that
         * exists.
         *
         * @return the configured socket address, or {@code null} if none is configured
         */
        public String getSocket() {
            return this.socket;
        }

        /**
         * Sets the explicit Workload API socket address ({@code spiffe.workload-api.socket}).
         *
         * @param socket the socket address, such as {@code unix:///run/spire/sockets/agent.sock} or
         *               {@code tcp://ip:port}; {@code null} or blank to fall back to auto-detection
         */
        public void setSocket(String socket) {
            this.socket = socket;
        }

        /**
         * Returns how long startup waits for the first X.509 SVID ({@code spiffe.workload-api.init-timeout});
         * defaults to 30 seconds.
         *
         * @return the initial SVID timeout
         */
        public Duration getInitTimeout() {
            return this.initTimeout;
        }

        /**
         * Sets how long startup waits for the first X.509 SVID ({@code spiffe.workload-api.init-timeout}).
         *
         * @param initTimeout the initial SVID timeout
         */
        public void setInitTimeout(Duration initTimeout) {
            this.initTimeout = initTimeout;
        }

        /**
         * Returns the hint selecting which X.509 SVID to use when the agent issues several
         * ({@code spiffe.workload-api.svid-hint}); unset by default.
         *
         * @return the SVID hint, or {@code null} if none is configured
         */
        public String getSvidHint() {
            return this.svidHint;
        }

        /**
         * Sets the hint selecting which X.509 SVID to use when the agent issues several
         * ({@code spiffe.workload-api.svid-hint}).
         *
         * @param svidHint the SVID hint, or {@code null} for none
         */
        public void setSvidHint(String svidHint) {
            this.svidHint = svidHint;
        }

        /**
         * Returns the socket paths probed, in order, when neither the socket property nor
         * {@code SPIFFE_ENDPOINT_SOCKET} is set ({@code spiffe.workload-api.known-sockets}); defaults to
         * {@link WorkloadApiAddress#KNOWN_SOCKETS}.
         *
         * @return the mutable list of socket paths to probe
         */
        public List<String> getKnownSockets() {
            return this.knownSockets;
        }

        /**
         * Sets the socket paths probed, in order, when neither the socket property nor
         * {@code SPIFFE_ENDPOINT_SOCKET} is set ({@code spiffe.workload-api.known-sockets}).
         *
         * @param knownSockets the absolute socket paths to probe
         */
        public void setKnownSockets(List<String> knownSockets) {
            this.knownSockets = knownSockets;
        }

        /**
         * Returns the upper bound for the reconnect backoff when the agent goes away
         * ({@code spiffe.workload-api.max-backoff}); defaults to 30 seconds.
         *
         * @return the maximum reconnect backoff
         */
        public Duration getMaxBackoff() {
            return this.maxBackoff;
        }

        /**
         * Sets the upper bound for the reconnect backoff when the agent goes away
         * ({@code spiffe.workload-api.max-backoff}).
         *
         * @param maxBackoff the maximum reconnect backoff
         */
        public void setMaxBackoff(Duration maxBackoff) {
            this.maxBackoff = maxBackoff;
        }
    }

    /**
     * The rotating SSL bundle(s) built from the X.509 SVID.
     * <p>
     * Bound from {@code spiffe.ssl}.
     */
    public static class Ssl extends Bundle {

        /** Register the SPIFFE SSL bundle(s). */
        private boolean enabled = true;

        /** Name of the default bundle, as used in server.ssl.bundle or spring.http.clients.ssl.bundle. */
        private String bundleName = "spiffe";

        /** Additional named bundles, each with its own trust settings (e.g. one per downstream service). */
        private Map<String, Bundle> bundles = new LinkedHashMap<>();

        /**
         * Returns whether the SPIFFE SSL bundles are registered ({@code spiffe.ssl.enabled}); {@code true} by default.
         *
         * @return {@code true} if the SSL bundles are registered
         */
        public boolean isEnabled() {
            return this.enabled;
        }

        /**
         * Sets whether the SPIFFE SSL bundles are registered ({@code spiffe.ssl.enabled}).
         *
         * @param enabled {@code true} to register the SSL bundles
         */
        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        /**
         * Returns the name of the default bundle ({@code spiffe.ssl.bundle-name}); {@code spiffe} by default.
         *
         * @return the default bundle name
         */
        public String getBundleName() {
            return this.bundleName;
        }

        /**
         * Sets the name of the default bundle ({@code spiffe.ssl.bundle-name}).
         *
         * @param bundleName the default bundle name
         */
        public void setBundleName(String bundleName) {
            this.bundleName = bundleName;
        }

        /**
         * Returns the additional named bundles ({@code spiffe.ssl.bundles}), keyed by bundle name; empty by default.
         *
         * @return the mutable map of named bundles
         */
        public Map<String, Bundle> getBundles() {
            return this.bundles;
        }

        /**
         * Sets the additional named bundles ({@code spiffe.ssl.bundles}).
         *
         * @param bundles the named bundles, keyed by bundle name
         */
        public void setBundles(Map<String, Bundle> bundles) {
            this.bundles = bundles;
        }
    }

    /**
     * Whom a bundle trusts besides peers that present an X.509-SVID.
     */
    public enum FallbackTrust {

        /** Nobody: every peer must present an X.509-SVID. */
        NONE,

        /**
         * Servers without an X.509-SVID are trusted like any HTTPS server: on the JVM's default certificate
         * authorities, with host name verification.
         */
        SYSTEM
    }

    /**
     * The trust settings of an SSL bundle.
     * <p>
     * Bound from {@code spiffe.ssl} for the default bundle and from {@code spiffe.ssl.bundles.<name>} for a named
     * one.
     */
    public static class Bundle {

        /** Peer SPIFFE ID patterns the bundle accepts. Empty means any ID from a trusted bundle. */
        private List<String> allowedIds = new ArrayList<>();

        /**
         * Trust for servers that present no X.509-SVID: none, or system for the JVM's certificate authorities with
         * host name verification, so one bundle can serve SPIFFE and ordinary HTTPS destinations.
         */
        private FallbackTrust fallbackTrust = FallbackTrust.NONE;

        /**
         * SPIFFE ID patterns per destination host. A listed host must present an X.509-SVID that matches; the
         * fallback trust never applies to it. A key is a host name, or *.domain for every name below a domain.
         */
        private Map<String, List<String>> hosts = new LinkedHashMap<>();

        /**
         * Name of a Spring Boot SSL bundle whose trust material also validates client certificates that carry no
         * SPIFFE ID, for a server whose callers have not all moved to SPIFFE.
         */
        private String additionalTrustBundle;

        /**
         * Returns the peer SPIFFE ID patterns this bundle accepts ({@code allowed-ids}); empty by default, which
         * accepts any ID from a trusted bundle.
         *
         * @return the mutable list of allowed peer SPIFFE ID patterns
         */
        public List<String> getAllowedIds() {
            return this.allowedIds;
        }

        /**
         * Sets the peer SPIFFE ID patterns this bundle accepts ({@code allowed-ids}).
         *
         * @param allowedIds the allowed peer SPIFFE ID patterns; empty accepts any ID from a trusted bundle
         */
        public void setAllowedIds(List<String> allowedIds) {
            this.allowedIds = allowedIds;
        }

        /**
         * Returns the trust for servers that present no X.509-SVID ({@code fallback-trust}); {@code none} by default.
         *
         * @return the fallback trust
         */
        public FallbackTrust getFallbackTrust() {
            return this.fallbackTrust;
        }

        /**
         * Sets the trust for servers that present no X.509-SVID ({@code fallback-trust}).
         *
         * @param fallbackTrust the fallback trust
         */
        public void setFallbackTrust(FallbackTrust fallbackTrust) {
            this.fallbackTrust = fallbackTrust;
        }

        /**
         * Returns the SPIFFE ID patterns required of each destination host ({@code hosts}); empty by default.
         *
         * @return the mutable map from host name to SPIFFE ID patterns
         */
        public Map<String, List<String>> getHosts() {
            return this.hosts;
        }

        /**
         * Sets the SPIFFE ID patterns required of each destination host ({@code hosts}).
         *
         * @param hosts the map from host name, or {@code *.domain}, to SPIFFE ID patterns
         */
        public void setHosts(Map<String, List<String>> hosts) {
            this.hosts = hosts;
        }

        /**
         * Returns the name of the Spring Boot SSL bundle that also validates client certificates without a SPIFFE ID
         * ({@code additional-trust-bundle}); unset by default.
         *
         * @return the bundle name, or {@code null}
         */
        public String getAdditionalTrustBundle() {
            return this.additionalTrustBundle;
        }

        /**
         * Sets the name of the Spring Boot SSL bundle that also validates client certificates without a SPIFFE ID
         * ({@code additional-trust-bundle}).
         *
         * @param additionalTrustBundle the bundle name
         */
        public void setAdditionalTrustBundle(String additionalTrustBundle) {
            this.additionalTrustBundle = additionalTrustBundle;
        }
    }

    /**
     * Inbound mTLS authorization, enforced as a web filter so it also works on Tomcat.
     * <p>
     * Bound from {@code spiffe.mtls}.
     */
    public static class Mtls {

        private final Server server = new Server();

        /**
         * Returns the server-side peer check settings ({@code spiffe.mtls.server}).
         *
         * @return the server-side settings, never {@code null}
         */
        public Server getServer() {
            return this.server;
        }

        /**
         * Server-side peer checks.
         * <p>
         * Bound from {@code spiffe.mtls.server}.
         */
        public static class Server {

            /** Client SPIFFE IDs allowed to call this application; empty disables enforcement. */
            private List<String> allowedIds = new ArrayList<>();

            /** Path patterns that skip enforcement, such as probes served on the main port. */
            private List<String> excludePaths = new ArrayList<>(List.of("/actuator/**", "/error"));

            /**
             * Returns the client SPIFFE ID patterns allowed to call this application
             * ({@code spiffe.mtls.server.allowed-ids}); empty by default, which disables enforcement.
             *
             * @return the mutable list of allowed client SPIFFE ID patterns
             */
            public List<String> getAllowedIds() {
                return this.allowedIds;
            }

            /**
             * Sets the client SPIFFE ID patterns allowed to call this application
             * ({@code spiffe.mtls.server.allowed-ids}).
             *
             * @param allowedIds the allowed client SPIFFE ID patterns; empty disables enforcement
             */
            public void setAllowedIds(List<String> allowedIds) {
                this.allowedIds = allowedIds;
            }

            /**
             * Returns the path patterns that skip enforcement, such as probes served on the main port
             * ({@code spiffe.mtls.server.exclude-paths}); defaults to {@code /actuator/**} and {@code /error}.
             *
             * @return the mutable list of excluded path patterns
             */
            public List<String> getExcludePaths() {
                return this.excludePaths;
            }

            /**
             * Sets the path patterns that skip enforcement ({@code spiffe.mtls.server.exclude-paths}).
             *
             * @param excludePaths the excluded path patterns
             */
            public void setExcludePaths(List<String> excludePaths) {
                this.excludePaths = excludePaths;
            }
        }
    }

    /**
     * JWT-SVID support.
     * <p>
     * Bound from {@code spiffe.jwt}.
     */
    public static class Jwt {

        private final Client client = new Client();

        private final ResourceServer resourceServer = new ResourceServer();

        /**
         * Returns the outbound JWT-SVID settings ({@code spiffe.jwt.client}).
         *
         * @return the client settings, never {@code null}
         */
        public Client getClient() {
            return this.client;
        }

        /**
         * Returns the inbound JWT-SVID validation settings ({@code spiffe.jwt.resource-server}).
         *
         * @return the resource server settings, never {@code null}
         */
        public ResourceServer getResourceServer() {
            return this.resourceServer;
        }

        /**
         * Outbound JWT-SVIDs.
         * <p>
         * Bound from {@code spiffe.jwt.client}.
         */
        public static class Client {

            /** Audience used when neither the request nor the host map names one. */
            private String defaultAudience;

            /** Audience per target host, e.g. orders.internal: spiffe://example.org/orders. */
            private Map<String, String> audiences = new LinkedHashMap<>();

            /** Add the bearer token to every RestClient, RestTemplate and WebClient built by Spring Boot. */
            private boolean autoApply = false;

            /** Renew a cached JWT-SVID when it has less than this left. */
            private Duration refreshMargin = Duration.ofMinutes(1);

            /**
             * Returns the audience used when neither the request nor the host map names one
             * ({@code spiffe.jwt.client.default-audience}); unset by default.
             *
             * @return the default audience, or {@code null} if none is configured
             */
            public String getDefaultAudience() {
                return this.defaultAudience;
            }

            /**
             * Sets the audience used when neither the request nor the host map names one
             * ({@code spiffe.jwt.client.default-audience}).
             *
             * @param defaultAudience the default audience; {@code null} or blank for none
             */
            public void setDefaultAudience(String defaultAudience) {
                this.defaultAudience = defaultAudience;
            }

            /**
             * Returns the audience per target host ({@code spiffe.jwt.client.audiences}); empty by default.
             * <p>
             * Keys are a bare host, or {@code host:port} to match only requests whose URI carries that explicit port.
             *
             * @return the mutable map of target host to audience
             */
            public Map<String, String> getAudiences() {
                return this.audiences;
            }

            /**
             * Sets the audience per target host ({@code spiffe.jwt.client.audiences}).
             *
             * @param audiences the map of target host (or {@code host:port}) to audience
             */
            public void setAudiences(Map<String, String> audiences) {
                this.audiences = audiences;
            }

            /**
             * Returns whether the bearer token is added to every {@code RestClient}, {@code RestTemplate} and
             * {@code WebClient} built by Spring Boot ({@code spiffe.jwt.client.auto-apply}); defaults to {@code false}.
             *
             * @return {@code true} if JWT-SVIDs are applied to every Spring Boot-built HTTP client
             */
            public boolean isAutoApply() {
                return this.autoApply;
            }

            /**
             * Sets whether the bearer token is added to every {@code RestClient}, {@code RestTemplate} and
             * {@code WebClient} built by Spring Boot ({@code spiffe.jwt.client.auto-apply}).
             *
             * @param autoApply {@code true} to apply JWT-SVIDs to every Spring Boot-built HTTP client
             */
            public void setAutoApply(boolean autoApply) {
                this.autoApply = autoApply;
            }

            /**
             * Returns how much lifetime a cached JWT-SVID may have left before it is renewed
             * ({@code spiffe.jwt.client.refresh-margin}); defaults to 1 minute.
             *
             * @return the JWT-SVID refresh margin
             */
            public Duration getRefreshMargin() {
                return this.refreshMargin;
            }

            /**
             * Sets how much lifetime a cached JWT-SVID may have left before it is renewed
             * ({@code spiffe.jwt.client.refresh-margin}).
             *
             * @param refreshMargin the JWT-SVID refresh margin
             */
            public void setRefreshMargin(Duration refreshMargin) {
                this.refreshMargin = refreshMargin;
            }
        }

        /**
         * Inbound JWT-SVID validation for Spring Security's resource server.
         * <p>
         * Bound from {@code spiffe.jwt.resource-server}.
         */
        public static class ResourceServer {

            /** Audiences this application accepts; setting any activates the SPIFFE JwtDecoder. */
            private List<String> audiences = new ArrayList<>();

            /** Caller SPIFFE IDs accepted; empty accepts any ID from a trusted bundle. */
            private List<String> allowedIds = new ArrayList<>();

            /**
             * Returns the audiences this application accepts ({@code spiffe.jwt.resource-server.audiences}); empty by
             * default. Setting any activates the SPIFFE {@code JwtDecoder}.
             *
             * @return the mutable list of accepted audiences
             */
            public List<String> getAudiences() {
                return this.audiences;
            }

            /**
             * Sets the audiences this application accepts ({@code spiffe.jwt.resource-server.audiences}).
             *
             * @param audiences the accepted audiences; at least one activates the SPIFFE {@code JwtDecoder}
             */
            public void setAudiences(List<String> audiences) {
                this.audiences = audiences;
            }

            /**
             * Returns the caller SPIFFE ID patterns accepted ({@code spiffe.jwt.resource-server.allowed-ids}); empty by
             * default, which accepts any ID from a trusted bundle.
             *
             * @return the mutable list of accepted caller SPIFFE ID patterns
             */
            public List<String> getAllowedIds() {
                return this.allowedIds;
            }

            /**
             * Sets the caller SPIFFE ID patterns accepted ({@code spiffe.jwt.resource-server.allowed-ids}).
             *
             * @param allowedIds the accepted caller SPIFFE ID patterns; empty accepts any ID from a trusted bundle
             */
            public void setAllowedIds(List<String> allowedIds) {
                this.allowedIds = allowedIds;
            }
        }
    }

    /**
     * Actuator health.
     * <p>
     * Bound from {@code spiffe.health}.
     */
    public static class Health {

        /** Report DOWN when the X.509 SVID has less than this left, which means rotation has stalled. */
        private Duration minRemaining = Duration.ofMinutes(5);

        /**
         * Returns the minimum remaining X.509 SVID lifetime below which health reports {@code DOWN}
         * ({@code spiffe.health.min-remaining}); defaults to 5 minutes.
         *
         * @return the minimum remaining SVID lifetime
         */
        public Duration getMinRemaining() {
            return this.minRemaining;
        }

        /**
         * Sets the minimum remaining X.509 SVID lifetime below which health reports {@code DOWN}
         * ({@code spiffe.health.min-remaining}).
         *
         * @param minRemaining the minimum remaining SVID lifetime
         */
        public void setMinRemaining(Duration minRemaining) {
            this.minRemaining = minRemaining;
        }
    }
}
