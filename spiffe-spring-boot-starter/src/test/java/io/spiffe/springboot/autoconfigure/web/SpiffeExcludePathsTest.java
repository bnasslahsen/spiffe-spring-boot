package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for the default of {@code spiffe.mtls.server.exclude-paths}.
 *
 * @author bnasslahsen
 */
class SpiffeExcludePathsTest {

    private final SpiffeProperties.Mtls.Server server = new SpiffeProperties().getMtls().getServer();

    @Test
    @DisplayName("by default the Actuator endpoints and the error page are excluded")
    void defaults() {
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, new MockEnvironment()))
                .containsExactly("/actuator/**", "/error");
    }

    @Test
    @DisplayName("the default follows management.endpoints.web.base-path")
    void customBasePath() {
        MockEnvironment environment = new MockEnvironment().withProperty("management.endpoints.web.base-path", "/manage/");
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, environment))
                .containsExactly("/manage/**", "/error");
    }

    @Test
    @DisplayName("an Actuator base path of / excludes nothing but the error page, never the whole application")
    void rootBasePath() {
        MockEnvironment environment = new MockEnvironment().withProperty("management.endpoints.web.base-path", "/");
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, environment)).containsExactly("/error");
    }

    @Test
    @DisplayName("configured exclude paths replace the default, and an empty list excludes nothing")
    void configured() {
        this.server.setExcludePaths(List.of("/probe"));
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, new MockEnvironment())).containsExactly("/probe");
        this.server.setExcludePaths(List.of());
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, new MockEnvironment())).isEmpty();
    }

    @Test
    @DisplayName("the error page follows server.error.path")
    void errorPath() {
        MockEnvironment environment = new MockEnvironment().withProperty("server.error.path", "/oops");
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, environment))
                .containsExactly("/actuator/**", "/oops");
    }
}
