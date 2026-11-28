package io.github.springbootspiffe.swa.agentless.exchange;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import com.sun.net.httpserver.HttpServer;

import io.github.springbootspiffe.swa.agentless.exchange.IdentityTypes;
import io.github.springbootspiffe.swa.agentless.exchange.SwaIdentityException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The metadata server, stood up locally.
 *
 * @author bnasslahsen
 */
class GcpMetadataCredentialSourceTest {

	private HttpServer server;

	private final List<String> requestedUris = new ArrayList<>();

	private int status = 200;

	private String body = "an-id-token";

	private String flavorHeader;

	@BeforeEach
	void startServer() throws IOException {
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.server.createContext("/computeMetadata/v1", exchange -> {
			this.requestedUris.add(exchange.getRequestURI().toString());
			this.flavorHeader = exchange.getRequestHeaders().getFirst("Metadata-Flavor");
			byte[] bytes = this.body.getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(this.status, bytes.length);
			try (OutputStream out = exchange.getResponseBody()) {
				out.write(bytes);
			}
		});
		this.server.start();
	}

	@AfterEach
	void stopServer() {
		this.server.stop(0);
	}

	@Test
	@DisplayName("asks for an identity token with the audience the server group expects")
	void fetchesAnIdentityToken() {
		this.body = "  eyJhbGciOi.payload.sig\n";

		String credential = source().credential("urn:panw:swa");

		assertThat(credential).isEqualTo("eyJhbGciOi.payload.sig");
		assertThat(this.requestedUris).containsExactly(
				"/computeMetadata/v1/instance/service-accounts/default/identity?audience=urn%3Apanw%3Aswa&format=full");
		// Required by the metadata server; its absence is a 403, which also blocks a tricked browser.
		assertThat(this.flavorHeader).isEqualTo("Google");
	}

	@Test
	@DisplayName("the audience is percent-encoded, because a resource name is full of slashes and colons")
	void audienceIsEncoded() {
		source().credential("//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/v");

		assertThat(this.requestedUris.get(0)).contains("audience=%2F%2Fiam.googleapis.com%2Fprojects%2F1");
	}

	@Test
	@DisplayName("reports the service account email as the runtime subject")
	void subject() {
		this.body = "askben-agent@prod-w00fo5.iam.gserviceaccount.com";

		assertThat(source().subject()).isEqualTo("askben-agent@prod-w00fo5.iam.gserviceaccount.com");
		assertThat(this.requestedUris).containsExactly("/computeMetadata/v1/instance/service-accounts/default/email");
	}

	@Test
	@DisplayName("a 404 is explained as the broken KSA-to-GSA binding it almost always is")
	void notFoundNamesTheLikelyCause() {
		this.status = 404;

		assertThatThrownBy(() -> source().credential("urn:panw:swa")).isInstanceOf(SwaIdentityException.class)
				.hasMessageContaining("iam.gke.io/gcp-service-account")
				.hasMessageContaining("roles/iam.workloadIdentityUser");
	}

	@Test
	@DisplayName("any other status carries the status and the body")
	void otherStatusesAreReported() {
		this.status = 403;
		this.body = "Metadata-Flavor header missing";

		assertThatThrownBy(() -> source().credential("urn:panw:swa")).isInstanceOf(SwaIdentityException.class)
				.hasMessageContaining("403")
				.hasMessageContaining("Metadata-Flavor header missing");
	}

	@Test
	@DisplayName("nothing listening is a deployment mistake, not an outage, and says so")
	void noMetadataServer() {
		GcpMetadataCredentialSource source = new GcpMetadataCredentialSource(
				"http://127.0.0.1:1/computeMetadata/v1", Duration.ofSeconds(2));

		assertThatThrownBy(() -> source.credential("urn:panw:swa")).isInstanceOf(SwaIdentityException.class)
				.hasMessageContaining("needs to run on Google Cloud");
	}

	@Test
	@DisplayName("an audience is not optional, and the check is local")
	void audienceIsRequired() {
		assertThatThrownBy(() -> source().credential(" ")).isInstanceOf(IllegalArgumentException.class);
		assertThat(this.requestedUris).isEmpty();
	}

	@Test
	@DisplayName("reports the identity type it produces")
	void identityType() {
		assertThat(source().identityType()).isEqualTo(IdentityTypes.GCP_SERVICE_ACCOUNT);
	}

	private GcpMetadataCredentialSource source() {
		return new GcpMetadataCredentialSource(
				"http://127.0.0.1:" + this.server.getAddress().getPort() + "/computeMetadata/v1/",
				Duration.ofSeconds(5));
	}
}
