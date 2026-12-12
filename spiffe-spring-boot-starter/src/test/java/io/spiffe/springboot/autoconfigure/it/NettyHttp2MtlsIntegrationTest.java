package io.spiffe.springboot.autoconfigure.it;

import org.springframework.boot.test.context.SpringBootTest;

import java.net.http.HttpClient;

/**
 * Runs the mTLS server scenarios against Reactor Netty with HTTP/2, negotiated through ALPN on java-spiffe's context.
 *
 * @author bnasslahsen
 */
@SpringBootTest(classes = MtlsTestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=reactive", "server.ssl.bundle=spiffe", "server.http2.enabled=true",
                "server.ssl.client-auth=need", "spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB, AbstractMtlsServerTest.SSL_ALLOWED_IDS,
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class NettyHttp2MtlsIntegrationTest extends AbstractMtlsServerTest {

    @Override
    HttpClient.Version expectedVersion() {
        return HttpClient.Version.HTTP_2;
    }
}
