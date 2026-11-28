package io.github.springbootspiffe.swa.agentless.exchange;

import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.grpc.Status;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The client against a real socket and a real TLS handshake.
 *
 * @author bnasslahsen
 */
class IdentityExchangeClientTest {

	private static final String TRUST_DOMAIN = "askben.test";

	private static final String SPIFFE_ID = "spiffe://" + TRUST_DOMAIN + FakeExchangeServer.SPIFFE_PATH;

	private TestPki pki;

	private FakeExchangeServer server;

	@BeforeEach
	void startServer() throws Exception {
		this.pki = new TestPki();
		this.server = new FakeExchangeServer(this.pki, TRUST_DOMAIN);
	}

	@AfterEach
	void stopServer() throws Exception {
		this.server.close();
	}

	@Test
	@DisplayName("exchanges a credential for a JWT-SVID over TLS, dialling an address the certificate does not name")
	void exchangeForJwtSvidOverTls() {
		try (IdentityExchangeClient client = new IdentityExchangeClient(config(TRUST_DOMAIN))) {
			JwtSvid svid = client.exchangeForJwtSvid(IdentityTypes.GCP_SERVICE_ACCOUNT, "an-id-token",
					List.of("//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/askben/providers/swa-oidc"));

			assertThat(svid.spiffeId()).isEqualTo(SPIFFE_ID);
			assertThat(svid.token()).startsWith("ey");
			assertThat(svid.expiresAt().getEpochSecond()).isEqualTo(FakeExchangeServer.EXPIRES_AT);
			assertThat(svid.issuedAt().getEpochSecond()).isEqualTo(FakeExchangeServer.ISSUED_AT);
		}

		// The credential travels in the protobuf payload, not in metadata and not as call credentials.
		assertThat(this.server.lastExchangeRequest().getIdentity().getType())
				.isEqualTo(IdentityTypes.GCP_SERVICE_ACCOUNT);
		assertThat(this.server.lastExchangeRequest().getIdentity().getPayload().toStringUtf8())
				.isEqualTo("an-id-token");
		// No client certificate on this channel, which is what makes the mTLS assertion below meaningful.
		assertThat(this.server.lastPeerChain()).isNull();
	}

	@Test
	@DisplayName("the two-call mTLS form works — the case the Python SDK cannot reach")
	void fetchJwtSvidOverMutualTls() throws Exception {
		try (IdentityExchangeClient client = new IdentityExchangeClient(config(TRUST_DOMAIN));
				AuthenticatedClient authenticated = client.exchangeForMtls(IdentityTypes.GCP_SERVICE_ACCOUNT,
						"an-id-token".getBytes(java.nio.charset.StandardCharsets.UTF_8))) {

			assertThat(authenticated.x509Svid().spiffeId()).isEqualTo(SPIFFE_ID);
			assertThat(authenticated.x509Svid().certChain()).hasSize(2);
			assertThat(authenticated.x509Svid().privateKeyPem()).startsWith("-----BEGIN PRIVATE KEY-----");

			// The external credential is presented once, above. This call authenticates with the SVID.
			JwtSvid refreshed = authenticated.fetchJwtSvid(List.of("urn:example:audience"));
			assertThat(refreshed.token()).startsWith("ey");
			assertThat(refreshed.spiffeId()).isEqualTo(SPIFFE_ID);
		}

		List<Certificate> peer = this.server.lastPeerChain();
		assertThat(peer).as("the mTLS channel presented no client certificate").isNotNull();
		assertThat(uriSans((X509Certificate) peer.get(0))).containsExactly(SPIFFE_ID);
	}

	@Test
	@DisplayName("identity verification is genuinely on: a server proving the wrong SPIFFE ID is refused")
	void wrongServerIdentityFailsTheHandshake() throws Exception {
		// Same CA, same trust domain, same address — only the URI SAN differs, so nothing but the identity check can refuse this.
		try (FakeExchangeServer impostor = new FakeExchangeServer(this.pki, TRUST_DOMAIN,
				"spiffe://" + TRUST_DOMAIN + "/not-the-server")) {
			ClientConfig config = ClientConfig.builder("127.0.0.1:" + impostor.port(), TRUST_DOMAIN)
					.extraRootCa(this.pki::caPem)
					.timeout(Duration.ofSeconds(5))
					.build();
			try (IdentityExchangeClient client = new IdentityExchangeClient(config)) {
				assertThatThrownBy(() -> client.exchangeForJwtSvid(IdentityTypes.GCP_SERVICE_ACCOUNT, "an-id-token",
						List.of("aud"))).isInstanceOf(SwaServerException.class);
			}
		}
	}

	@Test
	@DisplayName("the wrong trust domain has no bundle for what the server proves, and that is fatal too")
	void wrongTrustDomainFailsTheHandshake() {
		// The bundle is filed under the trust domain the client was configured with, and the certificate names a different one.
		ClientConfig config = ClientConfig.builder("127.0.0.1:" + this.server.port(), "somebody-elses.test")
				.extraRootCa(this.pki::caPem)
				.timeout(Duration.ofSeconds(5))
				.build();
		try (IdentityExchangeClient client = new IdentityExchangeClient(config)) {
			assertThatThrownBy(() -> client.exchangeForJwtSvid(IdentityTypes.GCP_SERVICE_ACCOUNT, "an-id-token",
					List.of("aud"))).isInstanceOf(SwaServerException.class);
		}
	}

	@Test
	@DisplayName("an untrusted issuer fails, so the extra CA is doing the work and not the JDK anchors")
	void unknownCaFailsTheHandshake() throws Exception {
		ClientConfig config = ClientConfig.builder("127.0.0.1:" + this.server.port(), TRUST_DOMAIN)
				.extraRootCa(new TestPki()::caPem)
				.timeout(Duration.ofSeconds(5))
				.build();
		try (IdentityExchangeClient client = new IdentityExchangeClient(config)) {
			assertThatThrownBy(() -> client.exchangeForJwtSvid(IdentityTypes.GCP_SERVICE_ACCOUNT, "an-id-token",
					List.of("aud"))).isInstanceOf(SwaServerException.class);
		}
	}

	@Test
	@DisplayName("a server status becomes the matching SDK exception, over the wire")
	void serverStatusIsMapped() throws Exception {
		try (FakeExchangeServer plaintext = new FakeExchangeServer(null, TRUST_DOMAIN)) {
			ClientConfig config = ClientConfig.builder("127.0.0.1:" + plaintext.port(), TRUST_DOMAIN)
					.tls(false)
					.timeout(Duration.ofSeconds(5))
					.build();
			try (IdentityExchangeClient client = new IdentityExchangeClient(config)) {
				plaintext.failWith(Status.UNAUTHENTICATED.withDescription("the exp claim is in the past"));
				assertThatThrownBy(() -> client.exchangeForJwtSvid(IdentityTypes.GCP_SERVICE_ACCOUNT, "x",
						List.of("aud"))).isInstanceOf(CredentialExpiredException.class);

				plaintext.failWith(Status.NOT_FOUND.withDescription("unknown identity type"));
				assertThatThrownBy(() -> client.exchangeForJwtSvid(IdentityTypes.GCP_SERVICE_ACCOUNT, "x",
						List.of("aud"))).isInstanceOf(UnknownIdentityTypeException.class);
			}
		}
	}

	@Test
	@DisplayName("an audience is required, and the check is local")
	void audienceIsRequired() {
		try (IdentityExchangeClient client = new IdentityExchangeClient(config(TRUST_DOMAIN))) {
			assertThatThrownBy(() -> client.exchangeForJwtSvid(IdentityTypes.GCP_SERVICE_ACCOUNT, "x", List.of()))
					.isInstanceOf(IllegalArgumentException.class);
		}
		assertThat(this.server.lastExchangeRequest()).as("a doomed request was still sent").isNull();
	}

	private ClientConfig config(String trustDomain) {
		return ClientConfig.builder("127.0.0.1:" + this.server.port(), trustDomain)
				.extraRootCa(this.pki::caPem)
				.timeout(Duration.ofSeconds(10))
				.build();
	}

	private static List<String> uriSans(X509Certificate cert) throws Exception {
		final int uriType = 6;
		return cert.getSubjectAlternativeNames()
				.stream()
				.filter(san -> ((Integer) san.get(0)) == uriType)
				.map(san -> (String) san.get(1))
				.toList();
	}
}
