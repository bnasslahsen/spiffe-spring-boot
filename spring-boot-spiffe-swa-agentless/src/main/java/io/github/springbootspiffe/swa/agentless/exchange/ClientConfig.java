package io.github.springbootspiffe.swa.agentless.exchange;

import java.time.Duration;
import java.util.Objects;
import java.util.function.Consumer;

import io.github.springbootspiffe.swa.agentless.exchange.trust.RootCaProvider;
import io.grpc.ManagedChannelBuilder;
import io.spiffe.exception.InvalidSpiffeIdException;
import io.spiffe.spiffeid.TrustDomain;

/**
 * Connection configuration for {@link IdentityExchangeClient}.
 *
 * @author bnasslahsen
 */
public final class ClientConfig {

	private final String serverAddress;

	private final String trustDomain;

	private final boolean tls;

	private final RootCaProvider extraRootCa;

	private final String mtlsServerAddress;

	private final String serverSpiffeId;

	private final Duration timeout;

	private final Consumer<ManagedChannelBuilder<?>> channelCustomizer;

	private ClientConfig(Builder builder) {
		this.serverAddress = builder.serverAddress;
		this.trustDomain = builder.trustDomain;
		this.tls = builder.tls;
		this.extraRootCa = builder.extraRootCa;
		this.mtlsServerAddress = builder.mtlsServerAddress;
		this.serverSpiffeId = builder.serverSpiffeId;
		this.timeout = builder.timeout;
		this.channelCustomizer = builder.channelCustomizer;
	}

	/** Starts a builder for the swa-server gRPC endpoint at {@code host:port} and its SPIFFE trust domain. */
	public static Builder builder(String serverAddress, String trustDomain) {
		return new Builder(serverAddress, trustDomain);
	}

	public String serverAddress() {
		return this.serverAddress;
	}

	public String trustDomain() {
		return this.trustDomain;
	}

	public boolean tls() {
		return this.tls;
	}

	public RootCaProvider extraRootCa() {
		return this.extraRootCa;
	}

	public Duration timeout() {
		return this.timeout;
	}

	public Consumer<ManagedChannelBuilder<?>> channelCustomizer() {
		return this.channelCustomizer;
	}

	/** Falls back to {@link #serverAddress()}, which is the normal deployment: one port, both RPCs. */
	public String resolvedMtlsServerAddress() {
		return this.mtlsServerAddress != null ? this.mtlsServerAddress : this.serverAddress;
	}

	/** The SPIFFE ID the server has to prove — {@code spiffe://<trust-domain>/server} unless overridden. */
	public String serverSpiffeId() {
		return this.serverSpiffeId != null ? this.serverSpiffeId : "spiffe://" + this.trustDomain + "/server";
	}

	@Override
	public String toString() {
		return "ClientConfig[serverAddress=" + this.serverAddress + ", trustDomain=" + this.trustDomain + ", tls="
				+ this.tls + ", serverSpiffeId=" + serverSpiffeId() + ", extraRootCa=" + this.extraRootCa + "]";
	}

	public static final class Builder {

		private final String serverAddress;

		private final String trustDomain;

		private boolean tls = true;

		private RootCaProvider extraRootCa;

		private String mtlsServerAddress;

		private String serverSpiffeId;

		private Duration timeout = Duration.ofSeconds(30);

		private Consumer<ManagedChannelBuilder<?>> channelCustomizer;

		private Builder(String serverAddress, String trustDomain) {
			this.serverAddress = Objects.requireNonNull(serverAddress, "serverAddress");
			this.trustDomain = Objects.requireNonNull(trustDomain, "trustDomain");
			if (this.trustDomain.contains("://")) {
				// Checked before TrustDomain.parse, which accepts a full SPIFFE URI and quietly returns just the domain part.
				throw new IllegalArgumentException(
						"trustDomain is a bare domain, not a SPIFFE URI: expected \"askben.cna\", got \"" + trustDomain + "\"");
			}
			try {
				// The parsed value is discarded on purpose: it lowercases, and the authority has to stay what the caller configured.
				TrustDomain.parse(this.trustDomain);
			}
			catch (InvalidSpiffeIdException | IllegalArgumentException ex) {
				throw new IllegalArgumentException("trustDomain \"" + trustDomain
						+ "\" is not a valid SPIFFE trust domain: " + ex.getMessage(), ex);
			}
		}

		/** Plaintext. Local development only — the credential travels in the request body. */
		public Builder tls(boolean tls) {
			this.tls = tls;
			return this;
		}

		public Builder extraRootCa(RootCaProvider extraRootCa) {
			this.extraRootCa = extraRootCa;
			return this;
		}

		/** Only needed when {@code FetchJWTSVID} is exposed on a different port from {@code Exchange}. */
		public Builder mtlsServerAddress(String mtlsServerAddress) {
			this.mtlsServerAddress = mtlsServerAddress;
			return this;
		}

		/** The identity the server has to prove, when it is not {@code spiffe://<trust-domain>/server}. */
		public Builder serverSpiffeId(String serverSpiffeId) {
			this.serverSpiffeId = Objects.requireNonNull(serverSpiffeId, "serverSpiffeId");
			return this;
		}

		/** Per-RPC deadline, applied to both RPCs. Default 30s. */
		public Builder timeout(Duration timeout) {
			this.timeout = Objects.requireNonNull(timeout, "timeout");
			return this;
		}

		/** Raw access to the channel builder, applied <em>after</em> this SDK's own settings so a caller can override them. */
		public Builder channelCustomizer(Consumer<ManagedChannelBuilder<?>> channelCustomizer) {
			this.channelCustomizer = channelCustomizer;
			return this;
		}

		public ClientConfig build() {
			if (this.tls && this.extraRootCa == null) {
				// Not a defaultable setting: with no bundle, no issuer can verify swa-server's certificate.
				throw new IllegalStateException("extraRootCa is required when tls is enabled: swa-server's"
						+ " certificate is issued by the trust domain's own CA, which no public root signs");
			}
			return new ClientConfig(this);
		}
	}
}
