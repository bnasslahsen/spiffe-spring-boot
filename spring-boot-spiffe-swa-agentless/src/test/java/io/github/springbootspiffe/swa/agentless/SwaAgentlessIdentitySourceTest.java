package io.github.springbootspiffe.swa.agentless;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import com.sun.net.httpserver.HttpServer;

import io.github.springbootspiffe.core.X509Snapshot;
import io.github.springbootspiffe.swa.agentless.exchange.ClientConfig;
import io.github.springbootspiffe.swa.agentless.exchange.FakeExchangeServer;
import io.github.springbootspiffe.swa.agentless.exchange.TestPki;
import io.github.springbootspiffe.swa.agentless.exchange.CredentialInvalidException;
import io.github.springbootspiffe.swa.agentless.exchange.IdentityExchangeClient;
import io.github.springbootspiffe.swa.agentless.exchange.WorkloadCredentialSource;
import io.grpc.Status;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * Tests for {@link SwaAgentlessIdentitySource}: exchange, JWT over mTLS, renewal and refusal.
 *
 * @author bnasslahsen
 */
class SwaAgentlessIdentitySourceTest {

	private static final String TD = "swa-java.demo";

	private static final String EXPECTED_ID = "spiffe://" + TD + FakeExchangeServer.SPIFFE_PATH;

	private TestPki pki;

	private FakeExchangeServer server;

	private IdentityExchangeClient client;

	private SwaAgentlessIdentitySource source;

	private final List<String> credentialAudiences = new CopyOnWriteArrayList<>();

	private final WorkloadCredentialSource credentials = new WorkloadCredentialSource() {
		@Override
		public String identityType() {
			return "gcp_service_account";
		}

		@Override
		public String credential(String audience) {
			credentialAudiences.add(audience);
			return "metadata-id-token";
		}
	};

	@BeforeEach
	void start() throws Exception {
		this.pki = new TestPki();
		this.server = new FakeExchangeServer(this.pki, TD);
		this.client = new IdentityExchangeClient(ClientConfig.builder("localhost:" + this.server.port(), TD)
				.extraRootCa(this.pki::caPem).timeout(Duration.ofSeconds(5)).build());
	}

	@AfterEach
	void stop() throws Exception {
		if (this.source != null) {
			this.source.close();
		}
		this.client.close();
		this.server.close();
	}

	private SwaAgentlessIdentitySource connect(String jwksUrl) {
		return new SwaAgentlessIdentitySource(this.client, this.credentials, this.pki::caPem,
				new SwaAgentlessIdentitySource.Settings(TD, "urn:panw:swa", 0.5, Duration.ofSeconds(5), jwksUrl,
						Duration.ofMinutes(5), Duration.ofSeconds(30)));
	}

	@Test
	@DisplayName("exchanges the platform credential for an X.509 SVID and trusts the trust-domain CA")
	void exchange() {
		this.source = connect(null);
		assertThat(this.source.spiffeId()).hasToString(EXPECTED_ID);
		assertThat(this.source.sourceType()).isEqualTo("swa-agentless");
		assertThat(this.source.x509Bundles().getBundles()).containsKey(TrustDomain.parse(TD));
		assertThat(this.credentialAudiences).containsExactly("urn:panw:swa");
		assertThat(this.server.lastExchangeRequest().getIdentity().getType()).isEqualTo("gcp_service_account");
		assertThat(this.source.jwtBundles()).isEmpty();
	}

	@Test
	@DisplayName("JWT-SVIDs come over the mTLS channel with no credential re-sent, and are cached")
	void jwtOverMtls() {
		this.source = connect(null);
		JwtSvid jwt = this.source.fetchJwtSvid("orders");
		assertThat(jwt.getSpiffeId()).hasToString(EXPECTED_ID);
		assertThat(jwt.getAudience()).containsExactly("orders");
		assertThat(this.server.lastPeerChain()).as("client certificate on FetchJWTSVID").isNotNull();
		assertThat(this.source.fetchJwtSvid("orders").getToken()).isEqualTo(jwt.getToken());
		assertThat(this.server.exchanges()).isEqualTo(1);
	}

	@Test
	@DisplayName("renews the X.509 SVID before it expires and notifies listeners")
	void renewal() {
		this.pki.leafTtl(Duration.ofSeconds(8));
		this.source = connect(null);
		List<X509Snapshot> seen = new CopyOnWriteArrayList<>();
		this.source.addListener(seen::add);
		var first = this.source.x509Svid().getLeaf().getSerialNumber();
		// Waits on the serial, not on any notification: the initial snapshot's notification can land after addListener.
		await().atMost(Duration.ofSeconds(15)).until(() -> seen.stream()
				.anyMatch(s -> !s.leaf().getSerialNumber().equals(first)));
		assertThat(this.source.x509Svid().getLeaf().getSerialNumber()).isNotEqualTo(first);
		assertThat(this.server.exchanges()).isGreaterThanOrEqualTo(2);
	}

	@Test
	@DisplayName("a refused attestation fails at construction, i.e. at startup")
	void refused() {
		this.server.failWith(Status.UNAUTHENTICATED.withDescription("token invalid"));
		assertThatThrownBy(() -> connect(null)).isInstanceOf(CredentialInvalidException.class);
	}

	@Test
	@DisplayName("with a JWKS URL, JWT bundles are loaded so inbound JWT-SVIDs can be validated")
	void jwks() throws Exception {
		HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		byte[] body = this.server.minter().jwksJson().getBytes(StandardCharsets.UTF_8);
		http.createContext("/jwks", exchange -> {
			exchange.sendResponseHeaders(200, body.length);
			exchange.getResponseBody().write(body);
			exchange.close();
		});
		http.start();
		try {
			this.source = connect("http://127.0.0.1:" + http.getAddress().getPort() + "/jwks");
			assertThat(this.source.jwtBundles()).isPresent();
			assertThat(this.source.jwtBundles().get().getBundles()).containsKey(TrustDomain.parse(TD));
		}
		finally {
			http.stop(0);
		}
	}
}
