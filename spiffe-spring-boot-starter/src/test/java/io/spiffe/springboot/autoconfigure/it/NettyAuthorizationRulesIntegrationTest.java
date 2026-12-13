package io.spiffe.springboot.autoconfigure.it;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

/**
 * Rules per path and lists refreshed at run time, on Reactor Netty.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = MtlsTestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=reactive", MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
@TestPropertySource(properties = { "server.ssl.bundle=spiffe", "server.ssl.client-auth=need",
        "spiffe.ssl.allowed-ids=" + AbstractAuthorizationRulesTest.BOB + "," + AbstractAuthorizationRulesTest.CAROL,
        "spiffe.mtls.server.allowed-ids=" + AbstractAuthorizationRulesTest.BOB,
        "spiffe.mtls.server.rules[0].paths=/actuator-like/**",
        "spiffe.mtls.server.rules[0].allowed-ids=" + AbstractAuthorizationRulesTest.CAROL })
class NettyAuthorizationRulesIntegrationTest extends AbstractAuthorizationRulesTest {
}
