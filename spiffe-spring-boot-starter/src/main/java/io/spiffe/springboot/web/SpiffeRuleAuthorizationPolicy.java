package io.spiffe.springboot.web;

import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.http.server.PathContainer;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The starter's {@link SpiffeAuthorizationPolicy}: rules per path, then a list for everything else.
 * <p>
 * The first rule whose paths, and methods if it names any, match the request decides: the caller must present an
 * X.509-SVID with one of that rule's SPIFFE IDs. A request that matches no rule falls to the general list, and when
 * that list is empty it is allowed, with or without an X.509-SVID.
 * <p>
 * Paths are matched the way Spring MVC and WebFlux match them to find a handler: as {@link PathPattern}s, against the
 * path within the application with each segment decoded and its {@code ;parameters} dropped. A rule for
 * {@code /admin/**} therefore also covers {@code /%61dmin/x} and {@code /admin;v=1/x}. A path that a container or
 * another framework could still read differently is refused outright while rules are in place, whoever the caller
 * is: one with a dot segment, an empty segment, a backslash, or an encoded slash, backslash, dot or percent sign.
 * <p>
 * The policy follows its {@link Settings}: they are read on every request and parsed again only when they have
 * changed. If new settings are invalid, or would accept any SPIFFE ID where the last ones did not, the last ones stay
 * in force and a warning is logged.
 */
public final class SpiffeRuleAuthorizationPolicy implements SpiffeAuthorizationPolicy {

    private static final Log log = LogFactory.getLog(SpiffeRuleAuthorizationPolicy.class);

    private static final List<String> AMBIGUOUS = List.of("//", "\\", "%2f", "%5c", "%2e", "%25", "%00");

    private final Supplier<Settings> source;

    private final AtomicReference<Compiled> current = new AtomicReference<>();

    private final AtomicReference<Settings> refused = new AtomicReference<>();

    /**
     * Creates a policy that follows a source of settings.
     *
     * @param source supplies the current settings, for example from configuration properties that can be bound again
     * @throws IllegalArgumentException if the first settings are not valid
     */
    public SpiffeRuleAuthorizationPolicy(Supplier<Settings> source) {
        this.source = Objects.requireNonNull(source, "source");
        this.current.set(new Compiled(source.get()));
    }

    /**
     * Creates a policy with fixed settings.
     *
     * @param settings the rules and the general list
     * @throws IllegalArgumentException if the settings are not valid
     */
    public SpiffeRuleAuthorizationPolicy(Settings settings) {
        this(() -> settings);
    }

    /**
     * Returns whether the policy can refuse anything: whether it has a rule or a general list.
     *
     * @return {@code false} if every request is allowed
     */
    public boolean isEnforcing() {
        Compiled compiled = compiled();
        return !compiled.rules.isEmpty() || !compiled.allowed.isAny();
    }

    @Override
    public Decision authorize(Request request) {
        Compiled compiled = compiled();
        SpiffeIdMatcher allowed = compiled.allowed;
        if (!compiled.rules.isEmpty()) {
            if (isAmbiguous(request.path())) {
                return Decision.deny("the request path is not in canonical form");
            }
            PathContainer path = PathContainer.parsePath(request.path());
            if (hasDotSegment(path)) {
                return Decision.deny("the request path is not in canonical form");
            }
            for (CompiledRule rule : compiled.rules) {
                if (rule.matches(request.method(), path)) {
                    return Decision.of(request, rule.allowed);
                }
            }
        }
        return allowed.isAny() ? Decision.allow() : Decision.of(request, allowed);
    }

    private Compiled compiled() {
        Compiled last = this.current.get();
        Settings now = this.source.get();
        if (last.settings.equals(now)) {
            return last;
        }
        if (opens(last.settings, now)) {
            if (!now.equals(this.refused.getAndSet(now))) {
                log.warn("Ignoring the new mTLS authorization rules, whose empty allowed-ids would accept any SPIFFE ID "
                        + "where the previous ones did not; restart the application to accept any SPIFFE ID: " + now);
            }
            return last;
        }
        try {
            Compiled next = new Compiled(now);
            this.current.set(next);
            log.info("mTLS authorization rules changed: " + next.settings);
            return next;
        } catch (RuntimeException ex) {
            if (!now.equals(this.refused.getAndSet(now))) {
                log.warn("Ignoring the new mTLS authorization rules, which are not valid; the previous ones stay in "
                        + "force: " + ex.getMessage(), ex);
            }
            return last;
        }
    }

    // An empty list accepts any SPIFFE ID, so a refresh may not empty one; only a restart can open the application.
    private static boolean opens(Settings last, Settings now) {
        boolean allOpen = now.rules().isEmpty() && now.allowedIds().isEmpty();
        boolean wasOpen = last.rules().isEmpty() && last.allowedIds().isEmpty();
        return (!last.allowedIds().isEmpty() && now.allowedIds().isEmpty()) || (allOpen && !wasOpen);
    }

    private static boolean isAmbiguous(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        return AMBIGUOUS.stream().anyMatch(lower::contains);
    }

    private static boolean hasDotSegment(PathContainer path) {
        return path.elements().stream().anyMatch(element -> element instanceof PathContainer.PathSegment segment
                && (segment.valueToMatch().equals(".") || segment.valueToMatch().equals("..")));
    }

    /**
     * What the policy enforces.
     *
     * @param rules      the rules per path, in the order they are tried
     * @param allowedIds the SPIFFE ID patterns for a request that matches no rule; empty allows any request
     */
    public record Settings(List<Rule> rules, List<String> allowedIds) {

        /**
         * Creates settings from copies of the lists, so they can be compared with later ones.
         */
        public Settings {
            rules = List.copyOf(rules);
            allowedIds = List.copyOf(allowedIds);
        }
    }

    /**
     * A rule: who may call some paths.
     *
     * @param paths      the path patterns the rule covers, in Spring's {@link PathPattern} syntax, such as
     *                   {@code /admin/**}; at least one
     * @param methods    the HTTP methods the rule covers; empty covers all, and {@code GET} covers {@code HEAD} too
     * @param allowedIds the SPIFFE ID patterns a caller must match; at least one
     */
    public record Rule(List<String> paths, List<String> methods, List<String> allowedIds) {

        /**
         * Creates a rule from copies of the lists.
         */
        public Rule {
            paths = List.copyOf(paths);
            methods = List.copyOf(methods);
            allowedIds = List.copyOf(allowedIds);
        }
    }

    private static final class Compiled {

        private final Settings settings;

        private final List<CompiledRule> rules;

        private final SpiffeIdMatcher allowed;

        Compiled(Settings settings) {
            this.settings = settings;
            this.rules = settings.rules().stream().map(CompiledRule::new).toList();
            this.allowed = SpiffeIdMatcher.of(settings.allowedIds());
        }
    }

    private static final class CompiledRule {

        private final List<PathPattern> paths;

        private final Set<String> methods;

        private final SpiffeIdMatcher allowed;

        CompiledRule(Rule rule) {
            if (rule.paths().isEmpty()) {
                throw new IllegalArgumentException("an mTLS authorization rule needs at least one path: " + rule);
            }
            if (rule.allowedIds().isEmpty()) {
                // An empty list would read as "any SPIFFE ID", which a rule should never mean by omission.
                throw new IllegalArgumentException(
                        "an mTLS authorization rule needs at least one allowed SPIFFE ID: " + rule);
            }
            this.paths = rule.paths().stream().map(PathPatternParser.defaultInstance::parse).toList();
            // Spring MVC and WebFlux send HEAD to the GET handler, so a rule on GET without HEAD could be bypassed.
            this.methods = rule.methods().stream().map(method -> method.trim().toUpperCase(Locale.ROOT))
                    .flatMap(method -> method.equals("GET") ? Stream.of("GET", "HEAD") : Stream.of(method))
                    .collect(Collectors.toUnmodifiableSet());
            this.allowed = SpiffeIdMatcher.of(rule.allowedIds());
        }

        boolean matches(String method, PathContainer path) {
            return (this.methods.isEmpty() || this.methods.contains(method.toUpperCase(Locale.ROOT)))
                    && this.paths.stream().anyMatch(pattern -> pattern.matches(path));
        }
    }
}
