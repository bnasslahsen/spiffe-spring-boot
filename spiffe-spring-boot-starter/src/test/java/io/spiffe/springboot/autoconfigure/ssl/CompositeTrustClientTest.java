package io.spiffe.springboot.autoconfigure.ssl;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.ssl.NoSuchSslBundleException;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * One SSL bundle for every outbound call of an application: SPIFFE services and ordinary HTTPS servers, through
 * clients that Spring Boot builds from the bundle.
 * <p>
 * The "system" certificate authorities are a trust store this test points the JVM at for its duration.
 *
 * @author bnasslahsen
 */
class CompositeTrustClientTest {

    private static final String SERVER = "spiffe://example.org/ns/demo/sa/server";

    private static final String OTHER = "spiffe://example.org/ns/demo/sa/other";

    private static final char[] PASSWORD = "test".toCharArray();

    private static final String[] TRUST_STORE_PROPERTIES = { "javax.net.ssl.trustStore",
            "javax.net.ssl.trustStorePassword", "javax.net.ssl.trustStoreType" };

    private static final TestPki PKI = TestPki.forTrustDomain("example.org");

    /** Stands for the public certificate authorities of the JVM's default trust store. */
    private static final TestPki PUBLIC_CA = TestPki.forTrustDomain("public-ca.example");

    private static final Map<String, String> savedProperties = new HashMap<>();

    private static final List<HttpsServer> servers = new ArrayList<>();

    private static Path trustStore;

    /** A SPIFFE service, one with another identity, a public site, and a public site with a certificate for another name. */
    private static String spiffeService;

    private static String otherSpiffeService;

    private static String site;

    private static String misnamedSite;

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeWorkloadApiAutoConfiguration.class,
                    SpiffeSslAutoConfiguration.class, SslAutoConfiguration.class))
            .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(PKI, "spiffe://example.org/app"));

    @BeforeAll
    static void start() throws Exception {
        KeyStore authorities = KeyStore.getInstance("PKCS12");
        authorities.load(null, null);
        authorities.setCertificateEntry("public-ca", PUBLIC_CA.ca());
        trustStore = Files.createTempFile("system-trust", ".p12");
        try (OutputStream out = Files.newOutputStream(trustStore)) {
            authorities.store(out, PASSWORD);
        }
        for (String property : TRUST_STORE_PROPERTIES) {
            savedProperties.put(property, System.getProperty(property));
        }
        System.setProperty("javax.net.ssl.trustStore", trustStore.toString());
        System.setProperty("javax.net.ssl.trustStorePassword", new String(PASSWORD));
        System.setProperty("javax.net.ssl.trustStoreType", "PKCS12");

        spiffeService = serve(svid(SERVER), "spiffe service");
        otherSpiffeService = serve(svid(OTHER), "other spiffe service");
        site = serve(key(PUBLIC_CA.issueForHost("localhost")), "public site");
        misnamedSite = serve(key(PUBLIC_CA.issueForHost("elsewhere.example")), "misnamed site");
    }

    @AfterAll
    static void stop() throws Exception {
        servers.forEach(server -> server.stop(0));
        savedProperties.forEach((property, value) -> {
            if (value != null) {
                System.setProperty(property, value);
            } else {
                System.clearProperty(property);
            }
        });
        Files.deleteIfExists(trustStore);
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "jdk", "reactor" })
    @DisplayName("fallback-trust=system: the bundle reaches SPIFFE services and ordinary HTTPS servers")
    void fallbackTrust(String client) {
        this.runner.withPropertyValues("spiffe.ssl.allowed-ids=" + SERVER, "spiffe.ssl.fallback-trust=system")
                .run(context -> {
                    RestClient rest = client(client, context.getBean(SslBundles.class).getBundle("spiffe"));

                    assertThat(get(rest, spiffeService)).isEqualTo("spiffe service");
                    assertThat(get(rest, site)).isEqualTo("public site");
                    assertThatThrownBy(() -> get(rest, otherSpiffeService)).as("a SPIFFE ID that is not allowed")
                            .isInstanceOf(ResourceAccessException.class);
                    assertThatThrownBy(() -> get(rest, misnamedSite)).as("a certificate for another host name")
                            .isInstanceOf(ResourceAccessException.class);
                });
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "jdk", "reactor" })
    @DisplayName("without fallback-trust, an ordinary HTTPS server is refused, as before")
    void noFallbackByDefault(String client) {
        this.runner.run(context -> {
            SslBundle bundle = context.getBean(SslBundles.class).getBundle("spiffe");
            RestClient rest = client(client, bundle);

            assertThat(bundle).hasToString("SpiffeSslBundle[any SPIFFE ID]");
            assertThat(get(rest, spiffeService)).isEqualTo("spiffe service");
            assertThatThrownBy(() -> get(rest, site)).isInstanceOf(ResourceAccessException.class);
        });
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "jdk", "reactor" })
    @DisplayName("a host rule requires that host to present its X.509-SVID, so the fallback cannot stand in for it")
    void hostRule(String client) {
        this.runner.withPropertyValues("spiffe.ssl.fallback-trust=system", "spiffe.ssl.hosts[localhost]=" + SERVER)
                .run(context -> {
                    RestClient rest = client(client, context.getBean(SslBundles.class).getBundle("spiffe"));

                    assertThat(get(rest, spiffeService)).isEqualTo("spiffe service");
                    assertThatThrownBy(() -> get(rest, site))
                            .as("a valid public certificate for localhost is not enough")
                            .isInstanceOf(ResourceAccessException.class);
                    assertThatThrownBy(() -> get(rest, otherSpiffeService)).as("another workload is not enough either")
                            .isInstanceOf(ResourceAccessException.class);
                });
    }

    @Test
    @DisplayName("the settings bind per bundle, with host names in the bracket form")
    void binding() {
        this.runner.withPropertyValues("spiffe.ssl.bundles.global.fallback-trust=system",
                "spiffe.ssl.bundles.global.hosts[payments.internal]=spiffe://example.org/payments",
                "spiffe.ssl.bundles.global.hosts[*.mesh.internal]=spiffe://example.org/ns/mesh/*,spiffe://example.org/gw")
                .run(context -> {
                    SslBundles bundles = context.getBean(SslBundles.class);
                    assertThat(bundles.getBundle("global")).hasToString("SpiffeSslBundle[CompositeSpiffeTrustManager["
                            + "any SPIFFE ID, hosts=[payments.internal, *.mesh.internal], otherServers=true, "
                            + "otherClients=false]]");
                    assertThat(bundles.getBundle("spiffe")).as("the default bundle is untouched")
                            .hasToString("SpiffeSslBundle[any SPIFFE ID]");
                });
    }

    @Test
    @DisplayName("startup fails on a host rule with no pattern and on an additional-trust-bundle that cannot be used")
    void invalidSettings() {
        this.runner.withPropertyValues("spiffe.ssl.hosts[payments.internal]=")
                .run(context -> assertThat(cause(context.getStartupFailure()))
                        .hasMessageContaining("needs at least one SPIFFE ID pattern"));
        this.runner.withPropertyValues("spiffe.ssl.additional-trust-bundle=missing")
                .run(context -> assertThat(cause(context.getStartupFailure()))
                        .isInstanceOf(NoSuchSslBundleException.class));
        this.runner.withPropertyValues("spiffe.ssl.bundles.orders.allowed-ids=spiffe://example.org/orders",
                "spiffe.ssl.additional-trust-bundle=orders")
                .run(context -> assertThat(cause(context.getStartupFailure()))
                        .hasMessageContaining("is a SPIFFE bundle"));
    }

    @Test
    @DisplayName("startup fails when the additional-trust-bundle has no trust store, instead of trusting the JVM's authorities")
    void additionalTrustBundleWithoutTrustMaterial() {
        TestPki.Issued identity = PUBLIC_CA.issueForHost("localhost");
        this.runner.withPropertyValues("spiffe.ssl.additional-trust-bundle=keys-only",
                "spring.ssl.bundle.pem.keys-only.keystore.certificate=" + identity.chainPem(),
                "spring.ssl.bundle.pem.keys-only.keystore.private-key=" + identity.keyPem())
                .run(context -> assertThat(cause(context.getStartupFailure()))
                        .hasMessageContaining("has no trust material"));
    }

    @Test
    @DisplayName("the additional trust is read from the bundle as it is now, so a reloaded bundle applies")
    void additionalTrustBundleFollowsReloads() {
        this.runner.withPropertyValues("spiffe.ssl.additional-trust-bundle=legacy",
                "spring.ssl.bundle.pem.legacy.truststore.certificate=" + PUBLIC_CA.caPem()).run(context -> {
                    SslBundles bundles = context.getBean(SslBundles.class);
                    javax.net.ssl.X509TrustManager trust = (javax.net.ssl.X509TrustManager) bundles.getBundle("spiffe")
                            .getManagers().getTrustManagers()[0];
                    assertThat(trust.getAcceptedIssuers()).contains(PUBLIC_CA.ca());
                    assertThat(trust.getAcceptedIssuers()).as("asked twice, answered from the same bundle")
                            .contains(PUBLIC_CA.ca());

                    TestPki replacement = TestPki.forTrustDomain("replacement-ca.example");
                    java.security.KeyStore store = java.security.KeyStore.getInstance("PKCS12");
                    store.load(null, null);
                    store.setCertificateEntry("ca", replacement.ca());
                    ((org.springframework.boot.ssl.SslBundleRegistry) bundles).updateBundle("legacy", SslBundle.of(
                            org.springframework.boot.ssl.SslStoreBundle.of(null, null, store)));

                    assertThat(trust.getAcceptedIssuers()).contains(replacement.ca()).doesNotContain(PUBLIC_CA.ca());
                });
    }

    private static Throwable cause(Throwable failure) {
        assertThat(failure).as("startup must fail").isNotNull();
        return NestedExceptionUtils.getMostSpecificCause(failure);
    }

    private static RestClient client(String kind, SslBundle bundle) {
        Function<HttpClientSettings, ?> builder = "jdk".equals(kind) ? ClientHttpRequestFactoryBuilder.jdk()::build
                : ClientHttpRequestFactoryBuilder.reactor()::build;
        HttpClientSettings settings = HttpClientSettings.ofSslBundle(bundle);
        return RestClient.builder()
                .requestFactory((org.springframework.http.client.ClientHttpRequestFactory) builder.apply(settings))
                .build();
    }

    private static String get(RestClient rest, String url) {
        return rest.get().uri(url).retrieve().body(String.class);
    }

    private static String serve(KeyManager key, String body) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[] { key }, null, null);
        HttpsServer server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        server.createContext("/", exchange -> {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.start();
        servers.add(server);
        return "https://localhost:" + server.getAddress().getPort() + "/";
    }

    private static KeyManager svid(String spiffeId) {
        X509Snapshot snapshot = PKI.snapshot(spiffeId);
        return new SpiffeKeyManager(snapshot::svid);
    }

    private static KeyManager key(TestPki.Issued issued) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry("key", issued.key(), PASSWORD, issued.chain());
        KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        factory.init(store, PASSWORD);
        return factory.getKeyManagers()[0];
    }
}
