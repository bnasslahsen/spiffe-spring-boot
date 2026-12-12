package io.spiffe.springboot.autoconfigure.it;

import org.springframework.boot.jetty.servlet.JettyServletWebServerFactory;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;

/**
 * Runs the mTLS server scenarios against Jetty.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = { MtlsTestApplication.class, JettyMtlsIntegrationTest.Jetty.class },
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=servlet", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", "spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB, AbstractMtlsServerTest.SSL_ALLOWED_IDS,
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class JettyMtlsIntegrationTest extends AbstractMtlsServerTest {

    /** Tomcat is on the test classpath too and would win; an application-defined factory selects Jetty. */
    @TestConfiguration(proxyBeanMethods = false)
    static class Jetty {

        @Bean
        JettyServletWebServerFactory jettyServletWebServerFactory() {
            return new JettyServletWebServerFactory();
        }
    }
}
