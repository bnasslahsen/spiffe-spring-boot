package io.spiffe.springboot.autoconfigure.it;

import org.springframework.boot.jetty.reactive.JettyReactiveWebServerFactory;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;

/**
 * Runs the mTLS server scenarios against Jetty serving a WebFlux application.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = { MtlsTestApplication.class, JettyReactiveMtlsIntegrationTest.Jetty.class },
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=reactive", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", "spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB, AbstractMtlsServerTest.SSL_ALLOWED_IDS,
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class JettyReactiveMtlsIntegrationTest extends AbstractMtlsServerTest {

    /** Reactor Netty is on the test classpath too; an application-defined factory selects Jetty. */
    @TestConfiguration(proxyBeanMethods = false)
    static class Jetty {

        @Bean
        JettyReactiveWebServerFactory jettyReactiveWebServerFactory() {
            return new JettyReactiveWebServerFactory();
        }
    }
}
