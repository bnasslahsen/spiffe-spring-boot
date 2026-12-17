package io.spiffe.springboot.autoconfigure.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpComponentsClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.reactive.ClientHttpConnectorBuilder;
import org.springframework.boot.http.client.reactive.HttpComponentsClientHttpConnectorBuilder;
import org.springframework.boot.restclient.autoconfigure.RestClientSsl;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundleRegistry;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webclient.autoconfigure.WebClientSsl;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.reactive.function.client.WebClient;

import javax.net.ssl.SSLPeerUnverifiedException;
import java.security.cert.CertificateException;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Calls a SPIFFE server with a RestClient on Apache HttpClient 5, which verifies hostnames itself by default.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = MtlsTestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=servlet", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", "spring.http.clients.imperative.factory=http-components",
                "spring.http.clients.reactive.connector=http-components", "spiffe.ssl.bundles.strict.allowed-ids=spiffe://example.org/ns/other/*",
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class HttpComponentsClientIntegrationTest {

    @LocalServerPort
    int port;

    @Autowired
    RestClient.Builder builder;

    @Autowired
    RestClientSsl ssl;

    @Autowired
    ClientHttpRequestFactoryBuilder<?> factoryBuilder;

    @Autowired
    WebClient.Builder webClientBuilder;

    @Autowired
    WebClientSsl webClientSsl;

    @Autowired
    ClientHttpConnectorBuilder<?> connectorBuilder;

    @Autowired
    SslBundles bundles;

    @Autowired
    SslBundleRegistry registry;

    @Test
    @DisplayName("a RestClient on Apache HttpClient 5 calls a SPIFFE server, though its SVID carries no DNS name")
    void restClientOnHttpComponents() {
        assertThat(this.factoryBuilder).isInstanceOf(HttpComponentsClientHttpRequestFactoryBuilder.class);
        RestClient client = this.builder.apply(this.ssl.fromBundle("spiffe")).build();

        String caller = client.get().uri("https://localhost:" + this.port + "/hello").retrieve().body(String.class);

        assertThat(caller).isEqualTo(MtlsTestApplication.SERVER_ID);
    }

    @Test
    @DisplayName("a WebClient on Apache HttpClient 5 calls a SPIFFE server too")
    void webClientOnHttpComponents() {
        assertThat(this.connectorBuilder).isInstanceOf(HttpComponentsClientHttpConnectorBuilder.class);
        WebClient client = this.webClientBuilder.apply(this.webClientSsl.fromBundle("spiffe")).build();

        String caller = client.get().uri("https://localhost:" + this.port + "/hello").retrieve().bodyToMono(String.class)
                .block(Duration.ofSeconds(10));

        assertThat(caller).isEqualTo(MtlsTestApplication.SERVER_ID);
    }

    @Test
    @DisplayName("dropping the hostname verifier does not drop the SPIFFE ID check: an unlisted server is refused")
    void allowListStillApplies() {
        RestClient client = this.builder.apply(this.ssl.fromBundle("strict")).build();

        RestClient.ResponseSpec response = client.get().uri("https://localhost:" + this.port + "/hello").retrieve();
        assertThatThrownBy(() -> response.body(String.class))
                .isInstanceOf(ResourceAccessException.class).rootCause().hasMessageContaining("is not one of");
    }

    @Test
    @DisplayName("a bundle that is not a SPIFFE bundle keeps HttpClient's hostname verification")
    void otherBundlesKeepHostnameVerification() {
        SslBundle spiffe = this.bundles.getBundle("spiffe");
        // Same key and CA as the spiffe bundle, so the handshake succeeds and only the hostname check can refuse.
        this.registry.registerBundle("plain", SslBundle.of(spiffe.getStores(), spiffe.getKey()));
        RestClient client = this.builder.apply(this.ssl.fromBundle("plain")).build();

        RestClient.ResponseSpec response = client.get().uri("https://localhost:" + this.port + "/hello").retrieve();
        assertThatThrownBy(() -> response.body(String.class))
                .isInstanceOf(ResourceAccessException.class).rootCause()
                // The JDK refuses during the handshake, or older HttpClient 5 releases refuse right after it.
                .satisfiesAnyOf(cause -> assertThat(cause).isInstanceOf(CertificateException.class)
                        .hasMessageContaining("No name matching localhost"),
                        cause -> assertThat(cause).isInstanceOf(SSLPeerUnverifiedException.class)
                                .hasMessageContaining("localhost"));
    }
}
