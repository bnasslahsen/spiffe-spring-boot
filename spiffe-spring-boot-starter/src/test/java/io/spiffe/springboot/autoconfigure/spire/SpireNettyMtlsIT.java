package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.springboot.autoconfigure.it.MtlsTestApplication;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * mTLS on Reactor Netty with SVIDs from a real SPIRE agent.
 */
@EnabledOnOs(OS.LINUX)
@SpringBootTest(classes = SpireTestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=reactive", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", AbstractSpireMtlsIT.SSL_ALLOWED_IDS,
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class SpireNettyMtlsIT extends AbstractSpireMtlsIT {

}
