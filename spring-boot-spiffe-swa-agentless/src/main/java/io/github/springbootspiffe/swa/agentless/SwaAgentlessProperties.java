package io.github.springbootspiffe.swa.agentless;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * IDIRA SWA agentless mode, under {@code spiffe.swa.agentless}; setting server-address turns it on.
 *
 * @author bnasslahsen
 */
@ConfigurationProperties("spiffe.swa.agentless")
public class SwaAgentlessProperties {

	/** swa-server IdentityExchange endpoint, host:port. */
	private String serverAddress;

	/** SPIFFE trust domain swa-server issues for, e.g. swa-java.demo. */
	private String trustDomain;

	/** TLS to swa-server; turn off only for local development. */
	private boolean tls = true;

	/** Trust-domain CA bundle URL (JSON or ?format=pem). */
	private String caBundleUrl;

	/** Trust-domain CA bundle file, PEM. */
	private String caBundlePath;

	/** SPIFFE ID swa-server must present; defaults to spiffe://<trust-domain>/server. */
	private String serverSpiffeId;

	/** Per-RPC and HTTP timeout. */
	private Duration timeout = Duration.ofSeconds(30);

	/** Audience of the platform credential presented to swa-server, as the server group expects. */
	private String credentialAudience = "urn:panw:swa";

	/** GCE/GKE metadata server base URL. */
	private String metadataBaseUrl = "http://metadata.google.internal/computeMetadata/v1";

	/** Fraction of the X.509 SVID lifetime after which it is re-exchanged. */
	private double renewRatio = 0.5;

	/** Trust-domain JWKS URL, needed only to validate inbound JWT-SVIDs in agentless mode. */
	private String jwtBundleUrl;

	/** How often the JWKS is re-read. */
	private Duration jwtBundleRefresh = Duration.ofMinutes(5);

	public String getServerAddress() {
		return this.serverAddress;
	}

	public void setServerAddress(String serverAddress) {
		this.serverAddress = serverAddress;
	}

	public String getTrustDomain() {
		return this.trustDomain;
	}

	public void setTrustDomain(String trustDomain) {
		this.trustDomain = trustDomain;
	}

	public boolean isTls() {
		return this.tls;
	}

	public void setTls(boolean tls) {
		this.tls = tls;
	}

	public String getCaBundleUrl() {
		return this.caBundleUrl;
	}

	public void setCaBundleUrl(String caBundleUrl) {
		this.caBundleUrl = caBundleUrl;
	}

	public String getCaBundlePath() {
		return this.caBundlePath;
	}

	public void setCaBundlePath(String caBundlePath) {
		this.caBundlePath = caBundlePath;
	}

	public String getServerSpiffeId() {
		return this.serverSpiffeId;
	}

	public void setServerSpiffeId(String serverSpiffeId) {
		this.serverSpiffeId = serverSpiffeId;
	}

	public Duration getTimeout() {
		return this.timeout;
	}

	public void setTimeout(Duration timeout) {
		this.timeout = timeout;
	}

	public String getCredentialAudience() {
		return this.credentialAudience;
	}

	public void setCredentialAudience(String credentialAudience) {
		this.credentialAudience = credentialAudience;
	}

	public String getMetadataBaseUrl() {
		return this.metadataBaseUrl;
	}

	public void setMetadataBaseUrl(String metadataBaseUrl) {
		this.metadataBaseUrl = metadataBaseUrl;
	}

	public double getRenewRatio() {
		return this.renewRatio;
	}

	public void setRenewRatio(double renewRatio) {
		this.renewRatio = renewRatio;
	}

	public String getJwtBundleUrl() {
		return this.jwtBundleUrl;
	}

	public void setJwtBundleUrl(String jwtBundleUrl) {
		this.jwtBundleUrl = jwtBundleUrl;
	}

	public Duration getJwtBundleRefresh() {
		return this.jwtBundleRefresh;
	}

	public void setJwtBundleRefresh(Duration jwtBundleRefresh) {
		this.jwtBundleRefresh = jwtBundleRefresh;
	}
}
