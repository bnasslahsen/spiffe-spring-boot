package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.SslInfo;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffePeerWebFilter}: enforcement and audit mode on WebFlux.
 *
 * @author bnasslahsen
 */
@ExtendWith(OutputCaptureExtension.class)
class SpiffePeerWebFilterTest {

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    private final SpiffeIdMatcher allowed = SpiffeIdMatcher.of("spiffe://example.org/a");

    /** Runs the filter and returns the response status, or null when the request reached the application. */
    private HttpStatus run(SpiffePeerWebFilter filter, String path, X509Certificate[] chain) {
        MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get(path);
        if (chain != null) {
            request.sslInfo(new SslInfo() {
                @Override
                public String getSessionId() {
                    return "test";
                }

                @Override
                public X509Certificate[] getPeerCertificates() {
                    return chain;
                }
            });
        }
        MockServerWebExchange exchange = MockServerWebExchange.from(request.build());
        AtomicBoolean reached = new AtomicBoolean();
        filter.filter(exchange, e -> {
            reached.set(true);
            return Mono.empty();
        }).block();
        return reached.get() ? null : (HttpStatus) exchange.getResponse().getStatusCode();
    }

    @Test
    @DisplayName("allow-list: through for listed, 403 for unlisted, 401 for no certificate, excluded paths skip")
    void enforced() {
        SpiffePeerWebFilter filter = new SpiffePeerWebFilter(this.allowed, List.of("/actuator/**"));
        assertThat(run(filter, "/x", this.pki.issue("spiffe://example.org/a").chain())).isNull();
        assertThat(run(filter, "/x", this.pki.issue("spiffe://example.org/b").chain())).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(run(filter, "/x", null)).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(run(filter, "/actuator/health", null)).isNull();
    }

    @Test
    @DisplayName("audit mode lets through what the allow-list would refuse, and logs each such request")
    void audit(CapturedOutput output) {
        SpiffePeerWebFilter filter = new SpiffePeerWebFilter(this.allowed, List.of("/actuator/**"), true);

        assertThat(run(filter, "/orders", this.pki.issue("spiffe://example.org/b").chain())).isNull();
        assertThat(output).contains("SPIFFE audit: GET /orders would be refused (403")
                .contains("spiffe://example.org/b is not allowed");

        assertThat(run(filter, "/orders", null)).isNull();
        assertThat(output).contains("SPIFFE audit: GET /orders would be refused (401");
    }

    @Test
    @DisplayName("audit mode logs nothing for an allowed caller")
    void auditIsQuietWhenAllowed(CapturedOutput output) {
        SpiffePeerWebFilter filter = new SpiffePeerWebFilter(this.allowed, List.of("/actuator/**"), true);
        assertThat(run(filter, "/orders", this.pki.issue("spiffe://example.org/a").chain())).isNull();
        assertThat(output).doesNotContain("SPIFFE audit");
    }
}
