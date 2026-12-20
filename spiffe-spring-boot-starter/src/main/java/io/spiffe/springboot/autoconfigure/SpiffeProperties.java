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

        /** Whether a Workload API is required: true fails startup without one, false never does; unset fails only when an allow-list or audience is configured. */
        private Boolean required;

        /** How long startup waits for the first X.509 SVID. */
        private Duration initTimeout = Duration.ofSeconds(30);

        /** Pick the SVID with this hint when the agent issues several; JWT-SVIDs are fetched for its SPIFFE ID. */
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
         * Returns whether a Workload API is required ({@code spiffe.workload-api.required}); unset by default.
         * <p>
         * {@code true}: the identity source is always created, startup waits up to {@link #getInitTimeout()} for the
         * socket to appear and fails without it. This does not look at the file system to decide, so it is the setting
         * to use with Spring AOT and native images, which decide at build time. {@code false}: the application starts
         * without SPIFFE when no socket is found, whatever else is configured. Unset: as {@code false}, except that
         * startup fails when no identity source exists while a setting that restricts callers is configured.
         *
         * @return {@code true}, {@code false}, or {@code null} if unset
         */
        public Boolean getRequired() {
            return this.required;
        }

        /**
         * Sets whether a Workload API is required ({@code spiffe.workload-api.required}).
         *
         * @param required {@code true} to fail startup without a Workload API, {@code false} to always start, or
         *                 {@code null} to fail only when a setting that restricts callers is configured
         */
        public void setRequired(Boolean required) {
            this.required = required;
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
         * ({@code spiffe.workload-api.svid-hint}); unset by default. JWT-SVIDs are fetched for that SVID's SPIFFE ID.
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
    public static class Ssl {

        /** Register the SPIFFE SSL bundle(s). */
        private boolean enabled = true;

        /** Name of the default bundle, as used in server.ssl.bundle or spring.http.clients.ssl.bundle. */
        private String bundleName = "spiffe";

        /** Peer SPIFFE IDs the default bundle's trust manager accepts; empty means the workload's trust domain, * any. */
        private List<String> allowedIds = new ArrayList<>();

        /** Extra named bundles with their own peer allow-list, typically one per upstream service. */
        private Map<String, Bundle> bundles = new LinkedHashMap<>();

        /**
         * Returns whether the SPIFFE SSL bundle(s) are registered ({@code spiffe.ssl.enabled}); defaults to
         * {@code true}.
         *
         * @return {@code true} if the SPIFFE SSL bundles are registered
         */
        public boolean isEnabled() {
            return this.enabled;
        }

        /**
         * Sets whether the SPIFFE SSL bundle(s) are registered ({@code spiffe.ssl.enabled}).
         *
         * @param enabled {@code true} to register the SPIFFE SSL bundles
         */
        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        /**
         * Returns the name of the default bundle, as used in {@code server.ssl.bundle} or
         * {@code spring.http.clients.ssl.bundle} ({@code spiffe.ssl.bundle-name}); defaults to {@code spiffe}.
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
         * Returns the peer SPIFFE ID patterns the default bundle's trust manager accepts
         * ({@code spiffe.ssl.allowed-ids}); empty by default, which accepts the workload's own trust domain only.
         * {@code *} accepts any ID from a trusted bundle, federated trust domains included.
         * <p>
         * Each entry is an exact SPIFFE ID, a path prefix ending in {@code /*}, or a bare
         * {@code spiffe://<trust-domain>} accepting the whole trust domain.
         *
         * @return the mutable list of allowed peer SPIFFE ID patterns
         */
        public List<String> getAllowedIds() {
            return this.allowedIds;
        }

        /**
         * Sets the peer SPIFFE ID patterns the default bundle's trust manager accepts ({@code spiffe.ssl.allowed-ids}).
         *
         * @param allowedIds the allowed peer SPIFFE ID patterns; empty accepts the workload's own trust domain
         */
        public void setAllowedIds(List<String> allowedIds) {
            this.allowedIds = allowedIds;
        }

        /**
         * Returns the extra named bundles, each with its own peer allow-list, typically one per upstream service
         * ({@code spiffe.ssl.bundles}); empty by default.
         *
         * @return the mutable map of bundle name to bundle settings, in declaration order
         */
        public Map<String, Bundle> getBundles() {
            return this.bundles;
        }

        /**
         * Sets the extra named bundles ({@code spiffe.ssl.bundles}).
         *
         * @param bundles the map of bundle name to bundle settings
         */
        public void setBundles(Map<String, Bundle> bundles) {
            this.bundles = bundles;
        }

        /**
         * A named bundle's peer allow-list.
         * <p>
         * Bound from {@code spiffe.ssl.bundles.<name>}.
         */
        public static class Bundle {

            private List<String> allowedIds = new ArrayList<>();

            /**
             * Returns the peer SPIFFE ID patterns this bundle's trust manager accepts
             * ({@code spiffe.ssl.bundles.<name>.allowed-ids}); empty by default, which accepts the workload's own trust
             * domain only; {@code *} accepts any ID from a trusted bundle.
             *
             * @return the mutable list of allowed peer SPIFFE ID patterns
             */
            public List<String> getAllowedIds() {
                return this.allowedIds;
            }

            /**
             * Sets the peer SPIFFE ID patterns this bundle's trust manager accepts
             * ({@code spiffe.ssl.bundles.<name>.allowed-ids}).
             *
             * @param allowedIds the allowed peer SPIFFE ID patterns; empty accepts the workload's own trust domain
             */
            public void setAllowedIds(List<String> allowedIds) {
                this.allowedIds = allowedIds;
            }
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

            /** What the peer authorization filter does with a caller the allow-list rejects. */
            public enum Mode {

                /** Refuse the request: 401 without an X.509-SVID, 403 for a SPIFFE ID that is not allowed. */
                ENFORCE,

                /** Log the request that would be refused, and let it through. */
                AUDIT
            }

            /** Client SPIFFE IDs allowed to call this application; empty disables enforcement. */
            private List<String> allowedIds = new ArrayList<>();

            /** What the filter does with a caller the allow-list rejects: enforce refuses it, audit logs it and lets it through. */
            private Mode mode = Mode.ENFORCE;

            /** Path patterns that skip enforcement, such as probes served on the main port; defaults to the Actuator base path and the error page (server.error.path). */
            private List<String> excludePaths;

            /**
             * Rules per path, tried in order before allowed-ids: the first rule that matches a request decides who
             * may make it.
             */
            private List<Rule> rules = new ArrayList<>();

            /**
             * Returns the rules per path ({@code spiffe.mtls.server.rules}); empty by default.
             *
             * @return the mutable list of rules, in the order they are tried
             */
            public List<Rule> getRules() {
                return this.rules;
            }

            /**
             * Sets the rules per path ({@code spiffe.mtls.server.rules}).
             *
             * @param rules the rules, in the order they are tried
             */
            public void setRules(List<Rule> rules) {
                this.rules = rules;
            }

            /**
             * Who may call some paths.
             * <p>
             * Bound from {@code spiffe.mtls.server.rules[n]}.
             */
            public static class Rule {

                /** Path patterns the rule covers, relative to the context path, such as /admin/**. */
                private List<String> paths = new ArrayList<>();

                /** HTTP methods the rule covers. Empty covers all methods. */
                private List<String> methods = new ArrayList<>();

                /** Client SPIFFE IDs allowed to make the requests the rule covers. At least one. */
                private List<String> allowedIds = new ArrayList<>();

                /**
                 * Returns the path patterns the rule covers ({@code paths}).
                 *
                 * @return the mutable list of path patterns
                 */
                public List<String> getPaths() {
                    return this.paths;
                }

                /**
                 * Sets the path patterns the rule covers ({@code paths}).
                 *
                 * @param paths the path patterns, relative to the context path
                 */
                public void setPaths(List<String> paths) {
                    this.paths = paths;
                }

                /**
                 * Returns the HTTP methods the rule covers ({@code methods}); empty covers all.
                 *
                 * @return the mutable list of HTTP methods
                 */
                public List<String> getMethods() {
                    return this.methods;
                }

                /**
                 * Sets the HTTP methods the rule covers ({@code methods}).
                 *
                 * @param methods the HTTP methods; empty covers all
                 */
                public void setMethods(List<String> methods) {
                    this.methods = methods;
                }

                /**
                 * Returns the client SPIFFE ID patterns allowed by the rule ({@code allowed-ids}).
                 *
                 * @return the mutable list of allowed client SPIFFE ID patterns
                 */
                public List<String> getAllowedIds() {
                    return this.allowedIds;
                }

                /**
                 * Sets the client SPIFFE ID patterns allowed by the rule ({@code allowed-ids}).
                 *
                 * @param allowedIds the allowed client SPIFFE ID patterns; at least one
                 */
                public void setAllowedIds(List<String> allowedIds) {
                    this.allowedIds = allowedIds;
                }
            }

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
             * Returns what the filter does with a caller the allow-list rejects ({@code spiffe.mtls.server.mode});
             * defaults to {@link Mode#ENFORCE}.
             *
             * @return the enforcement mode
             */
            public Mode getMode() {
                return this.mode;
            }

            /**
             * Sets what the filter does with a caller the allow-list rejects ({@code spiffe.mtls.server.mode}).
             *
             * @param mode {@link Mode#ENFORCE} to refuse the request, {@link Mode#AUDIT} to log it and let it through
             */
            public void setMode(Mode mode) {
                this.mode = mode;
            }

            /**
             * Returns the path patterns that skip enforcement, such as probes served on the main port
             * ({@code spiffe.mtls.server.exclude-paths}).
             * <p>
             * When unset, the web auto-configuration excludes everything under the Actuator base path
             * ({@code management.endpoints.web.base-path}, {@code /actuator} by default) and the error page
             * ({@code server.error.path}, {@code /error} by default). An Actuator base path of {@code /} excludes
             * nothing, since it would cover the whole application.
             *
             * @return the excluded path patterns, or {@code null} to use that default
             */
            public List<String> getExcludePaths() {
                return this.excludePaths;
            }

            /**
             * Sets the path patterns that skip enforcement ({@code spiffe.mtls.server.exclude-paths}).
             *
             * @param excludePaths the excluded path patterns; {@code null} for the default, empty to exclude nothing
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

            /** Audience used when neither the request nor the host map names one; refused with auto-apply. */
            private String defaultAudience;

            /** Audience per target host, e.g. orders.internal: spiffe://example.org/orders. */
            private Map<String, String> audiences = new LinkedHashMap<>();

            /** Add the bearer token to every RestClient, RestTemplate and WebClient built by Spring Boot, for the hosts in audiences. */
            private boolean autoApply = false;

            /** Renew a cached JWT-SVID when it has less than this left. */
            private Duration refreshMargin = Duration.ofMinutes(1);

            /** How many audience sets keep a cached JWT-SVID; the least recently used one is evicted beyond that. */
            private int cacheSize = 256;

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

            /**
             * Returns how many audience sets keep a cached JWT-SVID ({@code spiffe.jwt.client.cache-size}); defaults
             * to 256.
             * <p>
             * The bound matters when audiences come from request data: without it every new audience would stay
             * cached. Beyond it, the least recently used entry is evicted.
             *
             * @return the maximum number of cached JWT-SVIDs
             */
            public int getCacheSize() {
                return this.cacheSize;
            }

            /**
             * Sets how many audience sets keep a cached JWT-SVID ({@code spiffe.jwt.client.cache-size}).
             *
             * @param cacheSize the maximum number of cached JWT-SVIDs, at least 1
             */
            public void setCacheSize(int cacheSize) {
                this.cacheSize = cacheSize;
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

            /** Caller SPIFFE IDs accepted; empty means the workload's own trust domain, * any trusted ID. */
            private List<String> allowedIds = new ArrayList<>();

            /** Keep the application's other JwtDecoder for tokens that are not JWT-SVIDs, and route between the two. */
            private boolean coexist = true;

            /**
             * Returns whether JWT-SVID validation is combined with the application's other {@code JwtDecoder}
             * ({@code spiffe.jwt.resource-server.coexist}); defaults to {@code true}. When {@code true} and the
             * application has one other decoder, its own bean or the one Spring Boot builds from
             * {@code spring.security.oauth2.resourceserver.jwt.*}, tokens whose subject is a SPIFFE ID are validated as
             * JWT-SVIDs and every other token by that decoder. When {@code false}, the SPIFFE decoder is registered
             * alone and Spring Boot's own decoder backs off.
             *
             * @return {@code true} if the two decoders are combined
             */
            public boolean isCoexist() {
                return this.coexist;
            }

            /**
             * Sets whether JWT-SVID validation is combined with the application's other {@code JwtDecoder}
             * ({@code spiffe.jwt.resource-server.coexist}).
             *
             * @param coexist {@code false} to accept JWT-SVIDs only
             */
            public void setCoexist(boolean coexist) {
                this.coexist = coexist;
            }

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
             * default, which accepts the workload's own trust domain only; {@code *} accepts any ID from a trusted
             * bundle.
             *
             * @return the mutable list of accepted caller SPIFFE ID patterns
             */
            public List<String> getAllowedIds() {
                return this.allowedIds;
            }

            /**
             * Sets the caller SPIFFE ID patterns accepted ({@code spiffe.jwt.resource-server.allowed-ids}).
             *
             * @param allowedIds the accepted caller SPIFFE ID patterns; empty accepts the workload's own trust domain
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

        /** Report DOWN when the X.509 SVID has less than this left; unset by default, so min-remaining-ratio applies. */
        private Duration minRemaining;

        /** Report DOWN when the X.509 SVID has less than this fraction of its lifetime left, which means rotation has stalled. */
        private double minRemainingRatio = 0.2;

        /**
         * Returns the minimum remaining X.509 SVID lifetime below which health reports {@code DOWN}
         * ({@code spiffe.health.min-remaining}); unset by default.
         * <p>
         * When set, it replaces {@link #getMinRemainingRatio()}.
         *
         * @return the minimum remaining SVID lifetime, or {@code null} to use the ratio
         */
        public Duration getMinRemaining() {
            return this.minRemaining;
        }

        /**
         * Sets the minimum remaining X.509 SVID lifetime below which health reports {@code DOWN}
         * ({@code spiffe.health.min-remaining}).
         *
         * @param minRemaining the minimum remaining SVID lifetime, or {@code null} to use the ratio
         */
        public void setMinRemaining(Duration minRemaining) {
            this.minRemaining = minRemaining;
        }

        /**
         * Returns the fraction of the X.509 SVID's lifetime below which health reports {@code DOWN}
         * ({@code spiffe.health.min-remaining-ratio}); defaults to 0.2.
         * <p>
         * Agents renew an SVID well before it expires (SPIRE at half its lifetime), so an SVID with a fifth of its
         * lifetime left means rotation has stalled, whether SVIDs live for minutes or for days.
         *
         * @return the minimum remaining fraction of the SVID lifetime, between 0 and 1
         */
        public double getMinRemainingRatio() {
            return this.minRemainingRatio;
        }

        /**
         * Sets the fraction of the X.509 SVID's lifetime below which health reports {@code DOWN}
         * ({@code spiffe.health.min-remaining-ratio}).
         *
         * @param minRemainingRatio the minimum remaining fraction of the SVID lifetime, between 0 and 1
         */
        public void setMinRemainingRatio(double minRemainingRatio) {
            this.minRemainingRatio = minRemainingRatio;
        }
    }

}
