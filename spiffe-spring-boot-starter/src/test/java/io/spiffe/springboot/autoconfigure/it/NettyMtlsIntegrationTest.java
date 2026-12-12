package io.spiffe.springboot.autoconfigure.it;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * Runs the mTLS server scenarios against Reactor Netty.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = MtlsTestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=reactive", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", "spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB, AbstractMtlsServerTest.SSL_ALLOWED_IDS,
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class NettyMtlsIntegrationTest extends AbstractMtlsServerTest {

}
