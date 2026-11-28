package io.github.springbootspiffe.autoconfigure.it;

import java.math.BigInteger;
import java.time.Duration;

import io.github.springbootspiffe.core.X509Snapshot;
import io.github.springbootspiffe.core.tls.SpiffeCertificates;
import io.github.springbootspiffe.test.TestIdentitySource;
import io.spiffe.spiffeid.SpiffeId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * The same mTLS scenarios run against Tomcat and Reactor Netty.
 *
 * @author bnasslahsen
 */
abstract class AbstractMtlsServerTest {

	static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

	static final String CAROL = "spiffe://example.org/ns/demo/sa/carol";

	@LocalServerPort
	int port;

	@Autowired
	TestIdentitySource serverIdentity;

	final io.github.springbootspiffe.autoconfigure.MtlsClientAccess bob = new io.github.springbootspiffe.autoconfigure.MtlsClientAccess(
			new TestIdentitySource(MtlsTestApplication.PKI, BOB));

	final io.github.springbootspiffe.autoconfigure.MtlsClientAccess carol = new io.github.springbootspiffe.autoconfigure.MtlsClientAccess(
			new TestIdentitySource(MtlsTestApplication.PKI, CAROL));

	String url(String path) {
		return "https://localhost:" + this.port + path;
	}

	@Test
	@DisplayName("server.ssl.bundle=spiffe serves the SVID, needs no DNS SAN, and @SpiffePeer sees the caller")
	void mtlsWithPeerId() throws Exception {
		var result = this.bob.get(url("/hello"));
		assertThat(result.status()).isEqualTo(200);
		assertThat(result.body()).isEqualTo(BOB);
		assertThat(SpiffeCertificates.spiffeId(result.serverCertificate()))
				.contains(SpiffeId.parse(MtlsTestApplication.SERVER_ID));
	}

	@Test
	@DisplayName("spiffe.mtls.server.allowed-ids refuses a valid SVID that is not on the list")
	void disallowedCaller() throws Exception {
		assertThat(this.carol.get(url("/hello")).status()).isEqualTo(403);
	}

	@Test
	@DisplayName("a client with no SVID cannot complete the handshake when client-auth=need")
	void noClientCertificate() {
		assertThatThrownBy(() -> this.bob.getWithoutCertificate(url("/hello"))).isInstanceOf(Exception.class);
	}

	@Test
	@DisplayName("SVID rotation reaches the running server with no restart")
	void rotationWithoutRestart() throws Exception {
		BigInteger before = this.bob.get(url("/hello")).serverCertificate().getSerialNumber();
		X509Snapshot rotated = this.serverIdentity.rotate();
		await().atMost(Duration.ofSeconds(10)).pollInterval(Duration.ofMillis(200)).untilAsserted(() -> assertThat(
				this.bob.get(url("/hello")).serverCertificate().getSerialNumber())
				.isEqualTo(rotated.leaf().getSerialNumber()).isNotEqualTo(before));
	}
}
