package io.github.springbootspiffe.swa.agentless.exchange;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

import com.google.protobuf.ByteString;

import io.grpc.ManagedChannel;
import io.grpc.StatusRuntimeException;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.ExchangeRequest;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.ExchangeResponse;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.ExternalIdentity;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.IdentityExchangeGrpc;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.JWTParams;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.X509Params;

/**
 * Client for the SWA IdentityExchange service, exchanging a workload's platform credential for a SPIFFE SVID.
 *
 * @author bnasslahsen
 */
public final class IdentityExchangeClient implements AutoCloseable {

	private final ClientConfig config;

	private final ManagedChannel channel;

	private final IdentityExchangeGrpc.IdentityExchangeBlockingStub stub;

	/** Opens the channel; the CA bundle provider, if any, is called here, so a construction failure is a trust-material failure. */
	public IdentityExchangeClient(ClientConfig config) {
		this.config = Objects.requireNonNull(config, "config");
		this.channel = Channels.plain(config);
		this.stub = IdentityExchangeGrpc.newBlockingStub(this.channel);
	}

	/** Exchange a credential for a JWT-SVID in one round trip — the form a workload federating into a cloud provider wants. */
	public JwtSvid exchangeForJwtSvid(String identityType, byte[] payload, List<String> audiences) {
		if (audiences == null || audiences.isEmpty()) {
			throw new IllegalArgumentException("exchangeForJwtSvid needs at least one audience");
		}
		ExchangeRequest request = ExchangeRequest.newBuilder()
				.setIdentity(identity(identityType, payload))
				.setJwtParams(JWTParams.newBuilder().addAllAudience(audiences))
				.build();

		ExchangeResponse response = exchange(request);
		if (!response.hasJwtSvid()) {
			throw new SwaServerException("Exchange returned no jwt_svid, having been asked for one");
		}
		return JwtSvid.from(response.getJwtSvid());
	}

	/** Exchange a credential for an X.509 SVID, and get back a client that can mint JWT-SVIDs over mTLS without re-presenting it. */
	public AuthenticatedClient exchangeForMtls(String identityType, byte[] payload) {
		Csr csr = Csr.generate();
		ExchangeRequest request = ExchangeRequest.newBuilder()
				.setIdentity(identity(identityType, payload))
				.setX509Params(X509Params.newBuilder().setCsr(ByteString.copyFrom(csr.der())))
				.build();

		ExchangeResponse response = exchange(request);
		if (!response.hasX509Svid() || response.getX509Svid().getCertChainCount() == 0) {
			throw new SwaServerException("Exchange returned no x509_svid, having been asked for one");
		}
		io.github.springbootspiffe.swa.agentless.proto.spire.X509SVID issued = response.getX509Svid();
		X509Svid svid = X509Svid.fromDerChain(SpiffeIds.reassemble(issued.getId()),
				issued.getCertChainList(), csr.privateKey(), Instant.ofEpochSecond(issued.getExpiresAt()));
		return new AuthenticatedClient(svid, this.config);
	}

	/** Convenience for the common case: the credential is a JWT, so it is a String. */
	public JwtSvid exchangeForJwtSvid(String identityType, String jwt, List<String> audiences) {
		return exchangeForJwtSvid(identityType, jwt.getBytes(StandardCharsets.UTF_8), audiences);
	}

	/** The same convenience for the mTLS form. Both agentless identity types present a JWT. */
	public AuthenticatedClient exchangeForMtls(String identityType, String jwt) {
		return exchangeForMtls(identityType, jwt.getBytes(StandardCharsets.UTF_8));
	}

	public ClientConfig config() {
		return this.config;
	}

	@Override
	public void close() {
		this.channel.shutdownNow();
	}

	private static ExternalIdentity identity(String identityType, byte[] payload) {
		Objects.requireNonNull(identityType, "identityType");
		Objects.requireNonNull(payload, "payload");
		return ExternalIdentity.newBuilder()
				.setType(identityType)
				.setPayload(ByteString.copyFrom(payload))
				.build();
	}

	private ExchangeResponse exchange(ExchangeRequest request) {
		try {
			return this.stub.withDeadlineAfter(this.config.timeout().toMillis(), TimeUnit.MILLISECONDS)
					.exchange(request);
		}
		catch (StatusRuntimeException ex) {
			throw GrpcErrors.map(ex);
		}
	}
}
