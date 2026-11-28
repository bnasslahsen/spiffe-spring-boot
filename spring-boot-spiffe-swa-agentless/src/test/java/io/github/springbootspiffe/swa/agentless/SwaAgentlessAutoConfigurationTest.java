package io.github.springbootspiffe.swa.agentless;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import com.sun.net.httpserver.HttpServer;

import io.github.springbootspiffe.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.github.springbootspiffe.autoconfigure.ssl.SpiffeSslAutoConfiguration;
import io.github.springbootspiffe.core.SpiffeIdentitySource;
import io.github.springbootspiffe.swa.agentless.exchange.FakeExchangeServer;
import io.github.springbootspiffe.swa.agentless.exchange.TestPki;
import io.github.springbootspiffe.core.workloadapi.WorkloadApiIdentitySource;
import io.github.springbootspiffe.test.FakeWorkloadApiServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SwaAgentlessAutoConfiguration}: activation, precedence and misconfiguration.
 *
 * @author bnasslahsen
 */
class SwaAgentlessAutoConfigurationTest {

	private static final String TD = "swa-java.demo";

	@TempDir
	Path tmp;

	private TestPki pki;

	private FakeExchangeServer swaServer;

	private HttpServer metadata;

	private FakeWorkloadApiServer agent;

	private ApplicationContextRunner runner;

	@BeforeEach
	void start() throws Exception {
		this.pki = new TestPki();
		this.swaServer = new FakeExchangeServer(this.pki, TD);
		this.metadata = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.metadata.createContext("/computeMetadata/v1/instance/service-accounts/default/identity", exchange -> {
			byte[] body = "header.payload.signature".getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(exchange.getRequestHeaders().getFirst("Metadata-Flavor") != null ? 200 : 403,
					body.length);
			exchange.getResponseBody().write(body);
			exchange.close();
		});
		this.metadata.start();
		Path bundle = this.tmp.resolve("ca.pem");
		Files.write(bundle, this.pki.caPem());
		this.agent = FakeWorkloadApiServer.unixSocket();
		this.agent.pushX509(io.github.springbootspiffe.test.TestPki.forTrustDomain("spire.demo"), "spiffe://spire.demo/agent-backed");
		this.runner = new ApplicationContextRunner()
				.withConfiguration(AutoConfigurations.of(SwaAgentlessAutoConfiguration.class,
						SpiffeWorkloadApiAutoConfiguration.class, SpiffeSslAutoConfiguration.class, SslAutoConfiguration.class))
				.withPropertyValues("spiffe.swa.agentless.trust-domain=" + TD,
						"spiffe.swa.agentless.ca-bundle-path=" + bundle,
						"spiffe.swa.agentless.metadata-base-url=http://127.0.0.1:" + this.metadata.getAddress().getPort()
								+ "/computeMetadata/v1",
						"spiffe.workload-api.known-sockets=/nonexistent.sock");
	}

	@AfterEach
	void stop() throws Exception {
		this.swaServer.close();
		this.metadata.stop(0);
		this.agent.close();
	}

	@Test
	@DisplayName("inactive without server-address, so a Workload API socket is used as usual")
	void inactiveWithoutServerAddress() {
		this.runner.withPropertyValues("spiffe.workload-api.socket=" + this.agent.address()).run(context -> {
			assertThat(context).doesNotHaveBean(SwaAgentlessIdentitySource.class);
			assertThat(context).hasSingleBean(WorkloadApiIdentitySource.class);
		});
	}

	@Test
	@DisplayName("with server-address it exchanges via the GCP metadata token, wins over a socket, and feeds the spiffe SSL bundle")
	void activeAndPreferred() {
		this.runner.withPropertyValues("spiffe.swa.agentless.server-address=localhost:" + this.swaServer.port(),
				"spiffe.workload-api.socket=" + this.agent.address()).run(context -> {
					assertThat(context).hasSingleBean(SwaAgentlessIdentitySource.class);
					assertThat(context).doesNotHaveBean(WorkloadApiIdentitySource.class);
					assertThat(context.getBean(SpiffeIdentitySource.class).spiffeId().getTrustDomain().getName()).isEqualTo(TD);
					assertThat(this.swaServer.lastExchangeRequest().getIdentity().getPayload().toStringUtf8())
							.isEqualTo("header.payload.signature");
					assertThat(context.getBean(SslBundles.class).getBundleNames()).contains("spiffe");
				});
	}

	@Test
	@DisplayName("missing trust bundle or trust domain fails startup with the property name in the message")
	void misconfigured() {
		new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(SwaAgentlessAutoConfiguration.class))
				.withPropertyValues("spiffe.swa.agentless.server-address=localhost:1", "spiffe.swa.agentless.trust-domain=" + TD)
				.run(context -> assertThat(context.getStartupFailure()).rootCause().hasMessageContaining("ca-bundle-url"));
		new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(SwaAgentlessAutoConfiguration.class))
				.withPropertyValues("spiffe.swa.agentless.server-address=localhost:1")
				.run(context -> assertThat(context.getStartupFailure()).rootCause().hasMessageContaining("trust-domain"));
	}
}
