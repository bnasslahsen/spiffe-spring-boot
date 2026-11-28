package io.github.springbootspiffe.swa.agentless.exchange;

import java.util.List;
import java.util.concurrent.TimeUnit;

import io.grpc.ManagedChannel;
import io.grpc.StatusRuntimeException;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.FetchJWTSVIDRequest;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.FetchJWTSVIDResponse;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.IdentityExchangeGrpc;

/**
 * A client that has already proved who it is, and holds an X.509 SVID to say so.
 *
 * @author bnasslahsen
 */
public final class AuthenticatedClient implements AutoCloseable {

	private final X509Svid svid;

	private final ClientConfig config;

	private final Object lock = new Object();

	private ManagedChannel channel;

	private IdentityExchangeGrpc.IdentityExchangeBlockingStub stub;

	private boolean closed;

	AuthenticatedClient(X509Svid svid, ClientConfig config) {
		this.svid = svid;
		this.config = config;
	}

	/** The X.509 SVID obtained from {@code Exchange}, including the private key that matches it. */
	public X509Svid x509Svid() {
		return this.svid;
	}

	/** Mints a JWT-SVID over the mTLS channel; the caller's SPIFFE ID comes from the peer certificate, so no credential is re-submitted. */
	public JwtSvid fetchJwtSvid(List<String> audiences) {
		if (audiences == null || audiences.isEmpty()) {
			throw new IllegalArgumentException("fetchJwtSvid needs at least one audience");
		}
		IdentityExchangeGrpc.IdentityExchangeBlockingStub current = stub();
		try {
			FetchJWTSVIDResponse response = current
					.withDeadlineAfter(this.config.timeout().toMillis(), TimeUnit.MILLISECONDS)
					.fetchJWTSVID(FetchJWTSVIDRequest.newBuilder().addAllAudience(audiences).build());
			if (!response.hasJwtSvid()) {
				throw new SwaServerException("FetchJWTSVID returned no jwt_svid");
			}
			return JwtSvid.from(response.getJwtSvid());
		}
		catch (StatusRuntimeException ex) {
			throw GrpcErrors.map(ex);
		}
	}

	@Override
	public void close() {
		synchronized (this.lock) {
			this.closed = true;
			if (this.channel != null) {
				this.channel.shutdownNow();
				this.channel = null;
				this.stub = null;
			}
		}
	}

	private IdentityExchangeGrpc.IdentityExchangeBlockingStub stub() {
		synchronized (this.lock) {
			if (this.closed) {
				throw new IllegalStateException("this AuthenticatedClient is closed");
			}
			if (this.stub == null) {
				this.channel = Channels.mutualTls(this.config, this.svid);
				this.stub = IdentityExchangeGrpc.newBlockingStub(this.channel);
			}
			return this.stub;
		}
	}

	@Override
	public String toString() {
		return "AuthenticatedClient[" + this.svid.spiffeId() + "]";
	}
}
