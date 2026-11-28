package io.github.springbootspiffe.swa.agentless.exchange;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLSession;

import com.google.protobuf.ByteString;

import io.grpc.Grpc;
import io.grpc.InsecureServerCredentials;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerCredentials;
import io.grpc.ServerInterceptor;
import io.grpc.Status;
import io.grpc.TlsServerCredentials;
import io.grpc.TlsServerCredentials.ClientAuth;
import io.grpc.stub.StreamObserver;
import io.github.springbootspiffe.swa.agentless.proto.spire.JWTSVID;
import io.github.springbootspiffe.swa.agentless.proto.spire.SPIFFEID;
import io.github.springbootspiffe.swa.agentless.proto.spire.X509SVID;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.ExchangeRequest;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.ExchangeResponse;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.FetchJWTSVIDRequest;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.FetchJWTSVIDResponse;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.IdentityExchangeGrpc;

/**
 * A stand-in for swa-server: enough of {@code Exchange} and {@code FetchJWTSVID} to exercise the client against a real socket, a real TLS handshake and real generated stubs.
 *
 * @author bnasslahsen
 */
public final class FakeExchangeServer implements AutoCloseable {

	public static final String SPIFFE_PATH = "/gcp/service-account/project-id/prod-w00fo5/name/askben-agent";

	public static final long EXPIRES_AT = 1_700_003_600L;

	public static final long ISSUED_AT = 1_700_000_000L;

	private final Server server;

	private final AtomicReference<ExchangeRequest> lastExchangeRequest = new AtomicReference<>();

	private final AtomicReference<List<Certificate>> lastPeerChain = new AtomicReference<>();

	private final AtomicReference<Status> failWith = new AtomicReference<>();

	private final java.util.concurrent.atomic.AtomicInteger exchanges = new java.util.concurrent.atomic.AtomicInteger();

	private final io.github.springbootspiffe.test.JwtMinter minter;

	/** Serves TLS using {@code pki} as issuer, or plaintext when {@code pki} is {@code null}. */
	public FakeExchangeServer(TestPki pki, String trustDomain) throws Exception {
		this(pki, trustDomain, "spiffe://" + trustDomain + "/server");
	}

	/** {@code serverSpiffeId} is what goes in the certificate's URI SAN, so a client-unexpected value proves the identity check is doing work. */
	public FakeExchangeServer(TestPki pki, String trustDomain, String serverSpiffeId) throws Exception {
		this.minter = new io.github.springbootspiffe.test.JwtMinter(trustDomain);
		ServerCredentials credentials;
		if (pki == null) {
			credentials = InsecureServerCredentials.create();
		}
		else {
			TestPki.Issued issued = pki.serverCertificate(trustDomain, serverSpiffeId);
			credentials = TlsServerCredentials.newBuilder()
					.keyManager(utf8(issued.certPem()), utf8(issued.keyPem()))
					.trustManager(new ByteArrayInputStream(pki.caPem()))
					// OPTIONAL, not REQUIRE: the Exchange channel legitimately presents no certificate, since both RPCs share one port here as in a real deployment.
					.clientAuth(ClientAuth.OPTIONAL)
					.build();
		}
		this.server = Grpc.newServerBuilderForPort(0, credentials)
				.addService(new Service(pki, trustDomain))
				.intercept(peerCapture())
				.build()
				.start();
	}

	public int port() {
		return this.server.getPort();
	}

	public ExchangeRequest lastExchangeRequest() {
		return this.lastExchangeRequest.get();
	}

	/** The client certificate chain presented on the most recent call, or {@code null} if none was. */
	public List<Certificate> lastPeerChain() {
		return this.lastPeerChain.get();
	}

	public io.github.springbootspiffe.test.JwtMinter minter() {
		return this.minter;
	}

	public int exchanges() {
		return this.exchanges.get();
	}

	public void failWith(Status status) {
		this.failWith.set(status);
	}

	@Override
	public void close() throws InterruptedException {
		this.server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
	}

	private ServerInterceptor peerCapture() {
		return new ServerInterceptor() {
			@Override
			public <Q, S> ServerCall.Listener<Q> interceptCall(ServerCall<Q, S> call, Metadata headers,
					ServerCallHandler<Q, S> next) {
				SSLSession session = call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION);
				List<Certificate> chain = null;
				if (session != null) {
					try {
						chain = List.of(session.getPeerCertificates());
					}
					catch (javax.net.ssl.SSLPeerUnverifiedException ex) {
						// No client certificate. Expected on the Exchange channel.
						chain = null;
					}
				}
				FakeExchangeServer.this.lastPeerChain.set(chain);
				return next.startCall(call, headers);
			}
		};
	}

	private static ByteArrayInputStream utf8(String pem) {
		return new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8));
	}

	private final class Service extends IdentityExchangeGrpc.IdentityExchangeImplBase {

		private final TestPki pki;

		private final String trustDomain;

		private Service(TestPki pki, String trustDomain) {
			this.pki = pki;
			this.trustDomain = trustDomain;
		}

		@Override
		public void exchange(ExchangeRequest request, StreamObserver<ExchangeResponse> observer) {
			FakeExchangeServer.this.lastExchangeRequest.set(request);
			FakeExchangeServer.this.exchanges.incrementAndGet();
			Status failure = FakeExchangeServer.this.failWith.get();
			if (failure != null) {
				observer.onError(failure.asRuntimeException());
				return;
			}
			try {
				ExchangeResponse.Builder response = ExchangeResponse.newBuilder();
				if (request.hasJwtParams()) {
					response.setJwtSvid(jwtSvid(request.getJwtParams().getAudienceList()));
				}
				else if (request.hasX509Params()) {
					byte[] leaf = this.pki.signCsr(request.getX509Params().getCsr().toByteArray(), spiffeId());
					response.setX509Svid(X509SVID.newBuilder()
							.addCertChain(ByteString.copyFrom(leaf))
							.addCertChain(ByteString.copyFrom(this.pki.caDer()))
							.setId(id())
							.setExpiresAt(EXPIRES_AT));
				}
				else {
					observer.onError(Status.INVALID_ARGUMENT.withDescription("no svid_params").asRuntimeException());
					return;
				}
				observer.onNext(response.build());
				observer.onCompleted();
			}
			catch (Exception ex) {
				observer.onError(Status.INTERNAL.withDescription(String.valueOf(ex)).asRuntimeException());
			}
		}

		@Override
		public void fetchJWTSVID(FetchJWTSVIDRequest request, StreamObserver<FetchJWTSVIDResponse> observer) {
			Status failure = FakeExchangeServer.this.failWith.get();
			if (failure != null) {
				observer.onError(failure.asRuntimeException());
				return;
			}
			observer.onNext(FetchJWTSVIDResponse.newBuilder()
					.setJwtSvid(jwtSvid(request.getAudienceList()))
					.build());
			observer.onCompleted();
		}

		private JWTSVID jwtSvid(List<String> audiences) {
			// A real signed JWT-SVID, without iat as swa-server sometimes sends it.
			String token = FakeExchangeServer.this.minter.mint(spiffeId(), audiences,
					java.time.Instant.now().plusSeconds(300), false);
			return JWTSVID.newBuilder()
					.setToken(token)
					.setId(id())
					.setExpiresAt(EXPIRES_AT)
					.setIssuedAt(ISSUED_AT)
					.build();
		}

		private SPIFFEID id() {
			// Split across two fields exactly as the real server returns it — never as a URI; reassembly is the client's job.
			return SPIFFEID.newBuilder().setTrustDomain(this.trustDomain).setPath(SPIFFE_PATH).build();
		}

		private String spiffeId() {
			return "spiffe://" + this.trustDomain + SPIFFE_PATH;
		}
	}
}
