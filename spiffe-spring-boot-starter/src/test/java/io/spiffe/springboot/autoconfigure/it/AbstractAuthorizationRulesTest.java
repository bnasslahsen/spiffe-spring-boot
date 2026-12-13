package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.test.TestIdentitySource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.test.annotation.DirtiesContext;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Rules per path on a running server: {@code /actuator-like/**} is for carol, everything else for bob. Both pass the
 * TLS handshake; dave is added to the lists while the server runs.
 *
 * @author bnasslahsen
 */
abstract class AbstractAuthorizationRulesTest {

    static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    static final String CAROL = "spiffe://example.org/ns/demo/sa/carol";

    static final String DAVE = "spiffe://example.org/ns/demo/sa/dave";

    @LocalServerPort
    int port;

    @Autowired
    ConfigurableApplicationContext context;

    @Autowired
    SpiffeProperties properties;

    final MtlsClientAccess bob = new MtlsClientAccess(new TestIdentitySource(MtlsTestApplication.PKI, BOB));

    final MtlsClientAccess carol = new MtlsClientAccess(new TestIdentitySource(MtlsTestApplication.PKI, CAROL));

    final MtlsClientAccess dave = new MtlsClientAccess(new TestIdentitySource(MtlsTestApplication.PKI, DAVE));

    private int status(MtlsClientAccess client, String path) throws Exception {
        return client.get("https://localhost:" + this.port + path).status();
    }

    @Test
    @DisplayName("a rule decides for its paths, and the general list for the others")
    void rules() throws Exception {
        assertThat(status(this.carol, "/actuator-like/ping")).isEqualTo(200);
        assertThat(status(this.bob, "/actuator-like/ping")).isEqualTo(403);
        assertThat(status(this.bob, "/hello")).isEqualTo(200);
        assertThat(status(this.carol, "/hello")).isEqualTo(403);
    }

    @Test
    @DisplayName("a path written to slip past the rule does not reach the handler")
    void encodedPaths() throws Exception {
        // Without the rule, each of these is served by the /actuator-like/ping handler or refused by the server.
        for (String path : new String[] { "/%61ctuator-like/ping", "/actuator-like;x=1/ping", "/actuator-like/pin%67",
                "/hello/../actuator-like/ping", "/hello/..;/actuator-like/ping" }) {
            int status = status(this.bob, path);
            assertThat(status).as("bob on " + path).isNotEqualTo(200);
        }
        assertThat(status(this.carol, "/%61ctuator-like/ping")).as("carol may call it, however it is written")
                .isEqualTo(200);
    }

    /** What a configuration refresh does: binds the same properties bean again from the changed environment. */
    private void rebind(String... changed) {
        TestPropertyValues.of(changed).applyTo(this.context);
        Binder.get(this.context.getEnvironment()).bind("spiffe", Bindable.ofInstance(this.properties));
    }

    @Test
    @DirtiesContext
    @DisplayName("lists that are bound again apply to the running server: the rule, and the TLS allow-list")
    void refresh() throws Exception {
        assertThatThrownBy(() -> status(this.dave, "/hello")).as("dave is not on the TLS allow-list")
                .isInstanceOf(IOException.class);

        rebind("spiffe.ssl.allowed-ids=" + BOB + "," + CAROL + "," + DAVE);
        assertThat(status(this.dave, "/hello")).as("past the handshake, refused by the general list").isEqualTo(403);
        assertThat(status(this.dave, "/actuator-like/ping")).isEqualTo(403);

        // A list is bound from one property source, so the whole rule is given again.
        rebind("spiffe.mtls.server.rules[0].paths=/actuator-like/**",
                "spiffe.mtls.server.rules[0].allowed-ids=" + CAROL + "," + DAVE);
        assertThat(status(this.dave, "/actuator-like/ping")).isEqualTo(200);
        assertThat(status(this.dave, "/hello")).isEqualTo(403);

        rebind("spiffe.ssl.allowed-ids=" + BOB + "," + CAROL);
        assertThatThrownBy(() -> status(this.dave, "/actuator-like/ping")).as("removed from the TLS allow-list")
                .isInstanceOf(IOException.class);
    }
}
