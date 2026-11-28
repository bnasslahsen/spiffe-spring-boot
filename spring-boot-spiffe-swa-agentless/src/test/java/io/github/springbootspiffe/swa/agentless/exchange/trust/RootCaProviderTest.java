package io.github.springbootspiffe.swa.agentless.exchange.trust;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.springbootspiffe.swa.agentless.exchange.SwaIdentityException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Where the trust domain's CA comes from: a file, memory, or the management service.
 *
 * @author bnasslahsen
 */
class RootCaProviderTest {

	private static final String CERT = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

	@Test
	@DisplayName("reads a bundle from disk, and names the file when it cannot")
	void staticBundleFromDisk(@TempDir Path dir) throws IOException {
		Path file = Files.writeString(dir.resolve("swa-ca.pem"), CERT);
		assertThat(new StaticBundle(file).extraRootCaPem()).isEqualTo(CERT.getBytes(StandardCharsets.UTF_8));

		Path missing = dir.resolve("absent.pem");
		assertThatThrownBy(() -> new StaticBundle(missing).extraRootCaPem())
				.isInstanceOf(SwaIdentityException.class)
				.hasMessageContaining(missing.toString());
	}

	@Test
	@DisplayName("an inline bundle is copied in and copied out")
	void staticBundleInline() {
		byte[] source = CERT.getBytes(StandardCharsets.UTF_8);
		StaticBundle bundle = new StaticBundle(source);
		source[0] = 'X';

		byte[] first = bundle.extraRootCaPem();
		first[0] = 'Y';
		assertThat(bundle.extraRootCaPem()).isEqualTo(CERT.getBytes(StandardCharsets.UTF_8));
	}

	@Test
	@DisplayName("fetches the JSON envelope the management service actually returns")
	void fetchFromUrlParsesTheEnvelope() throws IOException {
		HttpServer server = serve(200, "{\"bundle\":\"" + CERT.replace("\n", "\\n") + "\"}");
		try {
			String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/ca-bundles";
			assertThat(new FetchFromUrl(url).extraRootCaPem()).isEqualTo(CERT.getBytes(StandardCharsets.UTF_8));
		}
		finally {
			server.stop(0);
		}
	}

	@Test
	@DisplayName("a non-2xx answer says which endpoint and which status")
	void fetchFromUrlReportsHttpFailure() throws IOException {
		HttpServer server = serve(503, "unavailable");
		try {
			String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/ca-bundles";
			assertThatThrownBy(() -> new FetchFromUrl(url).extraRootCaPem())
					.isInstanceOf(SwaIdentityException.class)
					.hasMessageContaining("503")
					.hasMessageContaining(url);
		}
		finally {
			server.stop(0);
		}
	}

	@Test
	@DisplayName("a file: URL is refused at construction, not at first use")
	void fetchFromUrlRejectsOtherSchemes() {
		assertThatThrownBy(() -> new FetchFromUrl("file:///etc/ssl/swa-ca.pem"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("http/https");
		assertThatThrownBy(() -> new FetchFromUrl("swa-server:8443")).isInstanceOf(IllegalArgumentException.class);
	}

	private static HttpServer serve(int status, String body) throws IOException {
		HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		server.createContext("/ca-bundles", exchange -> {
			exchange.sendResponseHeaders(status, bytes.length);
			try (OutputStream out = exchange.getResponseBody()) {
				out.write(bytes);
			}
		});
		server.start();
		return server;
	}
}
