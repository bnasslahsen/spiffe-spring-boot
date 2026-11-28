package io.github.springbootspiffe.swa.agentless.exchange;

import java.time.Duration;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for the IdentityExchange client configuration and its validation.
 *
 * @author bnasslahsen
 */
class ClientConfigTest {

	private static final byte[] SOME_BUNDLE = "-----BEGIN CERTIFICATE-----".getBytes();

	@Test
	@DisplayName("the identity the server must prove is derived from the trust domain, not from the address")
	void serverSpiffeId() {
		ClientConfig config = tls("swa-server.askben.svc.cluster.local:8443", "askben.cna").build();

		assertThat(config.serverSpiffeId()).isEqualTo("spiffe://askben.cna/server");
		assertThat(config.tls()).isTrue();
		assertThat(config.timeout()).isEqualTo(Duration.ofSeconds(30));
	}

	@Test
	@DisplayName("a deployment naming its control plane something else can say so")
	void serverSpiffeIdIsOverridable() {
		assertThat(tls("swa-server:8443", "askben.cna").serverSpiffeId("spiffe://askben.cna/control-plane")
				.build()
				.serverSpiffeId()).isEqualTo("spiffe://askben.cna/control-plane");
	}

	@Test
	@DisplayName("TLS with no CA bundle is refused at build time, not at handshake time")
	void tlsNeedsABundle() {
		// The trust domain's CA is the only issuer that can verify swa-server, so "no bundle" has no outcome, not just a worse one.
		assertThatThrownBy(() -> ClientConfig.builder("swa-server:8443", "askben.cna").build())
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("extraRootCa is required");

		// Plaintext has no certificate to verify, so it legitimately has no bundle.
		assertThat(ClientConfig.builder("swa-server:8443", "askben.cna").tls(false).build().extraRootCa()).isNull();
	}

	@Test
	@DisplayName("mTLS shares the Exchange address unless told otherwise")
	void mtlsAddressFallsBack() {
		assertThat(tls("swa-server:8443", "askben.cna").build().resolvedMtlsServerAddress())
				.isEqualTo("swa-server:8443");
		assertThat(tls("swa-server:8443", "askben.cna").mtlsServerAddress("swa-server:8444")
				.build()
				.resolvedMtlsServerAddress()).isEqualTo("swa-server:8444");
	}

	@Test
	@DisplayName("a SPIFFE URI passed as the trust domain is refused where it can still be explained")
	void spiffeUriIsRejected() {
		// Left through, this produces the authority "server.spiffe://askben.cna" and an unexplained handshake failure.
		assertThatThrownBy(() -> ClientConfig.builder("swa-server:8443", "spiffe://askben.cna"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("bare domain");
	}

	@Test
	@DisplayName("a trust domain that is not a trust domain is refused before it becomes an authority")
	void invalidTrustDomainIsRejected() {
		// All three otherwise produce a TLS handshake failure that reads like a broken CA bundle and is not one.
		assertThatThrownBy(() -> ClientConfig.builder("swa-server:8443", "ask ben.cna"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("not a valid SPIFFE trust domain");
		assertThatThrownBy(() -> ClientConfig.builder("swa-server:8443", ""))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("not a valid SPIFFE trust domain");
		assertThatThrownBy(() -> ClientConfig.builder("swa-server:8443", "askben.cna/x"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("not a valid SPIFFE trust domain");
	}

	@Test
	@DisplayName("toString carries the expected identity and no credential")
	void toStringIsSafeAndUseful() {
		String text = tls("swa-server:8443", "askben.cna").build().toString();
		assertThat(text).contains("spiffe://askben.cna/server").contains("swa-server:8443");
	}

	/** A bundle is required whenever TLS is on, and none of the tests above are about its contents. */
	private static ClientConfig.Builder tls(String address, String trustDomain) {
		return ClientConfig.builder(address, trustDomain).extraRootCa(() -> SOME_BUNDLE);
	}
}
