package io.spiffe.springboot.autoconfigure.it;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * Composite trust on Tomcat: SPIFFE callers and callers of a legacy certificate authority.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = MtlsTestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=servlet", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", AbstractCompositeTrustServerTest.SSL_ALLOWED_IDS,
                AbstractCompositeTrustServerTest.ADDITIONAL_TRUST, MtlsTestApplication.SECURITY_EXCLUDES })
class TomcatCompositeTrustIntegrationTest extends AbstractCompositeTrustServerTest {
}
