package io.github.springbootspiffe.autoconfigure;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.springbootspiffe.core.workloadapi.WorkloadApiAddress;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration for SPIFFE identity, under the {@code spiffe} prefix.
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

	public boolean isEnabled() {
		return this.enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public WorkloadApi getWorkloadApi() {
		return this.workloadApi;
	}

	public Ssl getSsl() {
		return this.ssl;
	}

	public Mtls getMtls() {
		return this.mtls;
	}

	public Jwt getJwt() {
		return this.jwt;
	}

	public Health getHealth() {
		return this.health;
	}

	/** Where and how to reach a node agent's Workload API. */
	public static class WorkloadApi {

		/** Socket address (unix:///path or tcp://host:port); defaults to SPIFFE_ENDPOINT_SOCKET, then the first known socket that exists. */
		private String socket;

		/** How long startup waits for the first X.509 SVID. */
		private Duration initTimeout = Duration.ofSeconds(30);

		/** Pick the SVID with this hint when the agent issues several. */
		private String svidHint;

		/** Paths probed, in order, when neither socket nor SPIFFE_ENDPOINT_SOCKET is set. */
		private List<String> knownSockets = new ArrayList<>(WorkloadApiAddress.KNOWN_SOCKETS);

		/** Upper bound for the reconnect backoff when the agent goes away. */
		private Duration maxBackoff = Duration.ofSeconds(30);

		public String getSocket() {
			return this.socket;
		}

		public void setSocket(String socket) {
			this.socket = socket;
		}

		public Duration getInitTimeout() {
			return this.initTimeout;
		}

		public void setInitTimeout(Duration initTimeout) {
			this.initTimeout = initTimeout;
		}

		public String getSvidHint() {
			return this.svidHint;
		}

		public void setSvidHint(String svidHint) {
			this.svidHint = svidHint;
		}

		public List<String> getKnownSockets() {
			return this.knownSockets;
		}

		public void setKnownSockets(List<String> knownSockets) {
			this.knownSockets = knownSockets;
		}

		public Duration getMaxBackoff() {
			return this.maxBackoff;
		}

		public void setMaxBackoff(Duration maxBackoff) {
			this.maxBackoff = maxBackoff;
		}
	}

	/** The rotating SSL bundle(s) built from the X.509 SVID. */
	public static class Ssl {

		/** Register the SPIFFE SSL bundle(s). */
		private boolean enabled = true;

		/** Name of the default bundle, as used in server.ssl.bundle or spring.http.clients.ssl.bundle. */
		private String bundleName = "spiffe";

		/** Peer SPIFFE IDs the default bundle's trust manager accepts; empty accepts any ID from a trusted bundle. */
		private List<String> allowedIds = new ArrayList<>();

		/** Extra named bundles with their own peer allow-list, typically one per upstream service. */
		private Map<String, Bundle> bundles = new LinkedHashMap<>();

		public boolean isEnabled() {
			return this.enabled;
		}

		public void setEnabled(boolean enabled) {
			this.enabled = enabled;
		}

		public String getBundleName() {
			return this.bundleName;
		}

		public void setBundleName(String bundleName) {
			this.bundleName = bundleName;
		}

		public List<String> getAllowedIds() {
			return this.allowedIds;
		}

		public void setAllowedIds(List<String> allowedIds) {
			this.allowedIds = allowedIds;
		}

		public Map<String, Bundle> getBundles() {
			return this.bundles;
		}

		public void setBundles(Map<String, Bundle> bundles) {
			this.bundles = bundles;
		}

		/** A named bundle's peer allow-list. */
		public static class Bundle {

			private List<String> allowedIds = new ArrayList<>();

			public List<String> getAllowedIds() {
				return this.allowedIds;
			}

			public void setAllowedIds(List<String> allowedIds) {
				this.allowedIds = allowedIds;
			}
		}
	}

	/** Inbound mTLS authorization, enforced as a web filter so it also works on Tomcat. */
	public static class Mtls {

		private final Server server = new Server();

		public Server getServer() {
			return this.server;
		}

		/** Server-side peer checks. */
		public static class Server {

			/** Client SPIFFE IDs allowed to call this application; empty disables enforcement. */
			private List<String> allowedIds = new ArrayList<>();

			/** Path patterns that skip enforcement, such as probes served on the main port. */
			private List<String> excludePaths = new ArrayList<>(List.of("/actuator/**", "/error"));

			public List<String> getAllowedIds() {
				return this.allowedIds;
			}

			public void setAllowedIds(List<String> allowedIds) {
				this.allowedIds = allowedIds;
			}

			public List<String> getExcludePaths() {
				return this.excludePaths;
			}

			public void setExcludePaths(List<String> excludePaths) {
				this.excludePaths = excludePaths;
			}
		}
	}

	/** JWT-SVID support. */
	public static class Jwt {

		private final Client client = new Client();

		private final ResourceServer resourceServer = new ResourceServer();

		public Client getClient() {
			return this.client;
		}

		public ResourceServer getResourceServer() {
			return this.resourceServer;
		}

		/** Outbound JWT-SVIDs. */
		public static class Client {

			/** Audience used when neither the request nor the host map names one. */
			private String defaultAudience;

			/** Audience per target host, e.g. orders.internal: spiffe://example.org/orders. */
			private Map<String, String> audiences = new LinkedHashMap<>();

			/** Add the bearer token to every RestClient, RestTemplate and WebClient built by Spring Boot. */
			private boolean autoApply = false;

			/** Renew a cached JWT-SVID when it has less than this left. */
			private Duration refreshMargin = Duration.ofMinutes(1);

			public String getDefaultAudience() {
				return this.defaultAudience;
			}

			public void setDefaultAudience(String defaultAudience) {
				this.defaultAudience = defaultAudience;
			}

			public Map<String, String> getAudiences() {
				return this.audiences;
			}

			public void setAudiences(Map<String, String> audiences) {
				this.audiences = audiences;
			}

			public boolean isAutoApply() {
				return this.autoApply;
			}

			public void setAutoApply(boolean autoApply) {
				this.autoApply = autoApply;
			}

			public Duration getRefreshMargin() {
				return this.refreshMargin;
			}

			public void setRefreshMargin(Duration refreshMargin) {
				this.refreshMargin = refreshMargin;
			}
		}

		/** Inbound JWT-SVID validation for Spring Security's resource server. */
		public static class ResourceServer {

			/** Audiences this application accepts; setting any activates the SPIFFE JwtDecoder. */
			private List<String> audiences = new ArrayList<>();

			/** Caller SPIFFE IDs accepted; empty accepts any ID from a trusted bundle. */
			private List<String> allowedIds = new ArrayList<>();

			public List<String> getAudiences() {
				return this.audiences;
			}

			public void setAudiences(List<String> audiences) {
				this.audiences = audiences;
			}

			public List<String> getAllowedIds() {
				return this.allowedIds;
			}

			public void setAllowedIds(List<String> allowedIds) {
				this.allowedIds = allowedIds;
			}
		}
	}

	/** Actuator health. */
	public static class Health {

		/** Report DOWN when the X.509 SVID has less than this left, which means rotation has stalled. */
		private Duration minRemaining = Duration.ofMinutes(5);

		public Duration getMinRemaining() {
			return this.minRemaining;
		}

		public void setMinRemaining(Duration minRemaining) {
			this.minRemaining = minRemaining;
		}
	}
}
