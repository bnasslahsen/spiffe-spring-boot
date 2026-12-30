package io.spiffe.springboot.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy.Decision;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy.Request;
import io.spiffe.springboot.web.SpiffeRuleAuthorizationPolicy.Rule;
import io.spiffe.springboot.web.SpiffeRuleAuthorizationPolicy.Settings;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for {@link SpiffeRuleAuthorizationPolicy}: rules per path, the general list, and paths written to slip past
 * a rule.
 */
class SpiffeRuleAuthorizationPolicyTest {

    private static final String APP = "spiffe://example.org/ns/shop/sa/web";

    private static final String OPS = "spiffe://example.org/ns/ops/sa/console";

    private static final String BATCH = "spiffe://example.org/ns/shop/sa/batch";

    /** /admin is for ops; writing orders is for the batch job; everything else is for the shop namespace. */
    private final SpiffeRuleAuthorizationPolicy policy = new SpiffeRuleAuthorizationPolicy(new Settings(List.of(
            new Rule(List.of("/admin/**", "/internal/{name}"), List.of(), List.of("spiffe://example.org/ns/ops/*")),
            new Rule(List.of("/orders/**"), List.of("post", "DELETE"), List.of(BATCH))),
            List.of("spiffe://example.org/ns/shop/*")));

    private Decision ask(String peer, String method, String path) {
        return this.policy.authorize(new Request((peer != null) ? SpiffeId.parse(peer) : null, method, path));
    }

    @Test
    @DisplayName("the first rule that matches the path decides, whatever the general list says")
    void rules() {
        assertThat(ask(OPS, "GET", "/admin/users").allowed()).isTrue();
        assertThat(ask(OPS, "GET", "/internal/cache").allowed()).isTrue();
        assertThat(ask(APP, "GET", "/admin/users").allowed()).as("allowed in general, not on /admin").isFalse();
        assertThat(ask(APP, "GET", "/admin").allowed()).as("/admin/** covers /admin").isFalse();
        assertThat(ask(null, "GET", "/admin/users").allowed()).isFalse();
    }

    @Test
    @DisplayName("a rule with methods covers those methods only")
    void methods() {
        assertThat(ask(BATCH, "POST", "/orders/1").allowed()).isTrue();
        assertThat(ask(APP, "POST", "/orders/1").allowed()).isFalse();
        assertThat(ask(APP, "delete", "/orders/1").allowed()).as("methods are not case-sensitive").isFalse();
        assertThat(ask(APP, "GET", "/orders/1").allowed()).as("reading falls to the general list").isTrue();
    }

    @Test
    @DisplayName("a rule on GET covers HEAD, which Spring MVC and WebFlux dispatch to the GET handler")
    void headIsUnderTheGetRule() {
        SpiffeRuleAuthorizationPolicy readers = new SpiffeRuleAuthorizationPolicy(new Settings(List.of(
                new Rule(List.of("/reports/**"), List.of("GET"), List.of(OPS))), List.of()));

        assertThat(readers.authorize(new Request(null, "HEAD", "/reports/1")).allowed()).isFalse();
        assertThat(readers.authorize(new Request(SpiffeId.parse(APP), "HEAD", "/reports/1")).allowed()).isFalse();
        assertThat(readers.authorize(new Request(SpiffeId.parse(OPS), "HEAD", "/reports/1")).allowed()).isTrue();
        assertThat(readers.authorize(new Request(null, "POST", "/reports/1")).allowed()).as("no rule on POST").isTrue();
    }

    @Test
    @DisplayName("a request that matches no rule falls to the general list")
    void generalList() {
        assertThat(ask(APP, "GET", "/catalog").allowed()).isTrue();
        assertThat(ask(OPS, "GET", "/catalog").allowed()).as("ops is allowed on its rules only").isFalse();
        assertThat(ask(null, "GET", "/catalog")).isEqualTo(
                Decision.deny("a SPIFFE X.509-SVID client certificate is required"));
        assertThat(ask(OPS, "GET", "/catalog").reason()).isEqualTo("SPIFFE ID " + OPS + " is not allowed");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "/%61dmin/users", "/admin;v=1/users", "/admin/users;jsessionid=1", "/ADMIN/../admin/users",
            "/admin/%75sers", "/admin/" })
    @DisplayName("a path that a framework would dispatch to /admin is under the /admin rule, however it is written")
    void encodedPathsStayUnderTheirRule(String path) {
        assertThat(ask(APP, "GET", path).allowed()).as("the shop workload on " + path).isFalse();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "/catalog/../admin/users", "/catalog/./x", "/catalog//admin/users", "/catalog/..;/admin",
            "/catalog/%2e%2e/admin", "/catalog/..%2Fadmin", "/catalog\\admin", "/catalog/%5cadmin", "/catalog/%252e%252e/x",
            "/catalog/x%00" })
    @DisplayName("with rules in place, a path that could be read in two ways is refused for every caller")
    void ambiguousPathsAreRefused(String path) {
        assertThat(ask(APP, "GET", path).reason()).isEqualTo("the request path is not in canonical form");
        assertThat(ask(OPS, "GET", path).allowed()).isFalse();
    }

    @Test
    @DisplayName("ordinary escapes are decoded, not refused")
    void ordinaryEscapes() {
        assertThat(ask(APP, "GET", "/catalog/caf%C3%A9%20noir").allowed()).isTrue();
    }

    @Test
    @DisplayName("without rules the policy is the single allow-list it was before, and without a list it allows all")
    void withoutRules() {
        SpiffeRuleAuthorizationPolicy listOnly = new SpiffeRuleAuthorizationPolicy(
                new Settings(List.of(), List.of(APP)));
        assertThat(listOnly.authorize(new Request(SpiffeId.parse(APP), "GET", "/x/../y")).allowed()).isTrue();
        assertThat(listOnly.authorize(new Request(SpiffeId.parse(OPS), "GET", "/x")).allowed()).isFalse();
        assertThat(listOnly.isEnforcing()).isTrue();

        SpiffeRuleAuthorizationPolicy open = new SpiffeRuleAuthorizationPolicy(new Settings(List.of(), List.of()));
        assertThat(open.authorize(new Request(null, "GET", "/x")).allowed()).isTrue();
        assertThat(open.isEnforcing()).isFalse();
    }

    @Test
    @DisplayName("a rule without a path, without an allowed ID, or with a bad pattern is refused at creation")
    void invalidRules() {
        Settings noPath = new Settings(List.of(new Rule(List.of(), List.of(), List.of(OPS))), List.of());
        Settings noAllowedId = new Settings(List.of(new Rule(List.of("/admin/**"), List.of(), List.of())), List.of());
        Settings badPattern = new Settings(List.of(new Rule(List.of("/admin/**"), List.of(), List.of("ops"))), List.of());
        assertThatThrownBy(() -> new SpiffeRuleAuthorizationPolicy(noPath))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("at least one path");
        assertThatThrownBy(() -> new SpiffeRuleAuthorizationPolicy(noAllowedId))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("at least one allowed SPIFFE ID");
        assertThatThrownBy(() -> new SpiffeRuleAuthorizationPolicy(badPattern))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("the policy follows its settings, and keeps the last valid ones when new ones are not valid")
    void refresh() {
        Rule adminForOps = new Rule(List.of("/admin/**"), List.of(), List.of(OPS));
        AtomicReference<Settings> settings = new AtomicReference<>(new Settings(List.of(adminForOps), List.of()));
        SpiffeRuleAuthorizationPolicy following = new SpiffeRuleAuthorizationPolicy(settings::get);
        Request appOnAdmin = new Request(SpiffeId.parse(APP), "GET", "/admin/users");
        assertThat(following.authorize(appOnAdmin).allowed()).isFalse();

        settings.set(new Settings(List.of(new Rule(List.of("/admin/**"), List.of(), List.of(OPS, APP))), List.of()));
        assertThat(following.authorize(appOnAdmin).allowed()).isTrue();

        settings.set(new Settings(List.of(new Rule(List.of("/admin/**"), List.of(), List.of())), List.of()));
        assertThat(following.authorize(appOnAdmin).allowed()).as("the invalid rule is ignored").isTrue();

        settings.set(new Settings(List.of(adminForOps), List.of()));
        assertThat(following.authorize(appOnAdmin).allowed()).isFalse();
    }

    @Test
    @DisplayName("a refresh that would accept any SPIFFE ID where the previous settings did not is ignored")
    void refreshThatOpensIsIgnored() {
        Rule adminForOps = new Rule(List.of("/admin/**"), List.of(), List.of(OPS));
        AtomicReference<Settings> settings = new AtomicReference<>(new Settings(List.of(adminForOps), List.of(OPS)));
        SpiffeRuleAuthorizationPolicy following = new SpiffeRuleAuthorizationPolicy(settings::get);
        Request appElsewhere = new Request(SpiffeId.parse(APP), "GET", "/orders");
        Request appOnAdmin = new Request(SpiffeId.parse(APP), "GET", "/admin/users");

        settings.set(new Settings(List.of(adminForOps), List.of()));
        assertThat(following.authorize(appElsewhere).allowed()).as("the general list stays").isFalse();

        settings.set(new Settings(List.of(), List.of()));
        assertThat(following.authorize(appOnAdmin).allowed()).as("the rules stay").isFalse();

        settings.set(new Settings(List.of(), List.of(OPS, APP)));
        assertThat(following.authorize(appElsewhere).allowed()).as("a list that is not empty applies").isTrue();
    }
}
