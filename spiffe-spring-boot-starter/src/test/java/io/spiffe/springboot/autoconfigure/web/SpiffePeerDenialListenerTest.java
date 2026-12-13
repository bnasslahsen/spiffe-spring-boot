package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.springboot.web.SpiffePeerAuthorizationFilter;
import io.spiffe.springboot.web.SpiffePeerDenial;
import io.spiffe.springboot.web.SpiffePeerDenialListener;
import io.spiffe.springboot.web.SpiffePeerWebFilter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.server.MockServerWebExchange;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that the auto-configured peer filters tell {@link SpiffePeerDenialListener} beans about refused requests.
 *
 * @author bnasslahsen
 */
class SpiffePeerDenialListenerTest {

    static final TestPki PKI = TestPki.forTrustDomain("example.org");

    static final String[] PROPERTIES = { "spiffe.mtls.server.allowed-ids=spiffe://example.org/bob" };

    @Test
    @DisplayName("servlet: a 401 and a 403 reach the listener with status, caller, method and path; an allowed call does not")
    @SuppressWarnings("unchecked")
    void servlet() {
        new WebApplicationContextRunner().withConfiguration(AutoConfigurations.of(SpiffeWebAutoConfiguration.class))
                .withUserConfiguration(Listeners.class).withPropertyValues(PROPERTIES).run(context -> {
                    SpiffePeerAuthorizationFilter filter = (SpiffePeerAuthorizationFilter) context
                            .getBean(FilterRegistrationBean.class).getFilter();

                    assertThat(servletCall(filter, null)).isEqualTo(401);
                    assertThat(servletCall(filter, "spiffe://example.org/mallory")).isEqualTo(403);
                    assertThat(servletCall(filter, "spiffe://example.org/bob")).isEqualTo(200);

                    List<SpiffePeerDenial> denials = context.getBean(Listeners.class).denials;
                    assertThat(denials).hasSize(2);
                    assertThat(denials.get(0)).isEqualTo(new SpiffePeerDenial(401, null, "GET", "/orders", true,
                            "a SPIFFE X.509-SVID client certificate is required"));
                    assertThat(denials.get(1).status()).isEqualTo(403);
                    assertThat(denials.get(1).peer()).hasToString("spiffe://example.org/mallory");
                    assertThat(denials.get(1).reason()).isEqualTo("SPIFFE ID spiffe://example.org/mallory is not allowed");
                });
    }

    @Test
    @DisplayName("reactive: a 401 reaches the listener, and a listener that throws does not change the answer")
    void reactive() {
        new ReactiveWebApplicationContextRunner().withConfiguration(AutoConfigurations.of(SpiffeWebAutoConfiguration.class))
                .withUserConfiguration(Listeners.class).withPropertyValues(PROPERTIES).run(context -> {
                    SpiffePeerWebFilter filter = context.getBean(SpiffePeerWebFilter.class);
                    MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/orders"));

                    filter.filter(exchange, e -> {
                        throw new AssertionError("the chain must not run");
                    }).block();

                    assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
                    assertThat(context.getBean(Listeners.class).denials)
                            .containsExactly(new SpiffePeerDenial(401, null, "GET", "/orders", true,
                            "a SPIFFE X.509-SVID client certificate is required"));
                });
    }

    @Test
    @DisplayName("audit mode: the listener hears of the request it lets through, marked as not enforced")
    void audit() {
        new WebApplicationContextRunner().withConfiguration(AutoConfigurations.of(SpiffeWebAutoConfiguration.class))
                .withUserConfiguration(Listeners.class).withPropertyValues(PROPERTIES)
                .withPropertyValues("spiffe.mtls.server.mode=audit").run(context -> {
                    SpiffePeerAuthorizationFilter filter = (SpiffePeerAuthorizationFilter) context
                            .getBean(FilterRegistrationBean.class).getFilter();

                    assertThat(servletCall(filter, "spiffe://example.org/mallory")).isEqualTo(200);

                    List<SpiffePeerDenial> denials = context.getBean(Listeners.class).denials;
                    assertThat(denials).hasSize(1);
                    assertThat(denials.get(0).status()).isEqualTo(403);
                    assertThat(denials.get(0).enforced()).isFalse();
                });
    }

    private static int servletCall(SpiffePeerAuthorizationFilter filter, String spiffeId) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        if (spiffeId != null) {
            request.setAttribute("jakarta.servlet.request.X509Certificate",
                    new X509Certificate[] { PKI.issue(spiffeId).toX509Svid().getChain().get(0) });
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response.getStatus();
    }

    @Configuration(proxyBeanMethods = false)
    static class Listeners {

        final List<SpiffePeerDenial> denials = new CopyOnWriteArrayList<>();

        @Bean
        TestIdentitySource source() {
            return new TestIdentitySource(PKI, "spiffe://example.org/server");
        }

        @Bean
        SpiffePeerDenialListener failing() {
            return denial -> {
                throw new IllegalStateException("listener bug");
            };
        }

        @Bean
        SpiffePeerDenialListener recording() {
            return this.denials::add;
        }
    }
}
