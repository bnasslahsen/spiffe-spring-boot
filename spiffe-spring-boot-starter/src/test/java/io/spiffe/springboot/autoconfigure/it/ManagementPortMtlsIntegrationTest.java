package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.test.TestIdentitySource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import java.util.Arrays;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * An Actuator server on its own port applies the SPIFFE bundle's allow-list, like the main server.
 */
class ManagementPortMtlsIntegrationTest {

    private static final String BOOT = "org.springframework.boot.";

    private static final String JETTY_SERVLET = BOOT
            + "jetty.autoconfigure.actuate.web.server.JettyServletManagementContextAutoConfiguration";

    private static final String JETTY_REACTIVE = BOOT
            + "jetty.autoconfigure.actuate.web.server.JettyReactiveManagementContextAutoConfiguration";

    private static final String TOMCAT_SERVLET = BOOT
            + "tomcat.autoconfigure.actuate.web.server.TomcatServletManagementContextAutoConfiguration,"
            + BOOT + "tomcat.autoconfigure.servlet.TomcatServletWebServerAutoConfiguration";

    private static final String TOMCAT_REACTIVE = BOOT
            + "tomcat.autoconfigure.actuate.web.server.TomcatReactiveManagementContextAutoConfiguration,"
            + BOOT + "tomcat.autoconfigure.reactive.TomcatReactiveWebServerAutoConfiguration";

    /** Every server is on the test classpath, so each case excludes the others. */
    private static String excludes(String server) {
        String base = MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES;
        if (server.equals("jetty")) {
            return Arrays.stream(base.split(",")).filter(name -> !name.contains(".jetty."))
                    .collect(Collectors.joining(","))
                    + "," + TOMCAT_SERVLET + "," + JETTY_REACTIVE + "," + TOMCAT_REACTIVE;
        }
        return base + "," + JETTY_SERVLET + "," + JETTY_REACTIVE + "," + TOMCAT_REACTIVE;
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "tomcat, servlet", "jetty, servlet", "netty, reactive" })
    @DisplayName("spiffe.ssl.allowed-ids applies at the handshake on a separate management port")
    void allowListAppliesOnTheManagementPort(String server, String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                "--spring.main.web-application-type=" + type, "--server.port=0", "--management.server.port=0",
                "--management.server.ssl.bundle=spiffe", "--management.server.ssl.client-auth=need",
                "--" + AbstractMtlsServerTest.SSL_ALLOWED_IDS, "--" + excludes(server))) {
            String url = "https://localhost:" + context.getEnvironment().getProperty("local.management.port")
                    + "/actuator/health";

            assertThat(client(AbstractMtlsServerTest.BOB).get(url).status()).isEqualTo(200);
            MtlsClientAccess dave = client(AbstractMtlsServerTest.DAVE);
            assertThatThrownBy(() -> dave.get(url)).isInstanceOf(Exception.class);
        }
    }

    private static MtlsClientAccess client(String spiffeId) {
        return new MtlsClientAccess(new TestIdentitySource(MtlsTestApplication.PKI, spiffeId));
    }
}
