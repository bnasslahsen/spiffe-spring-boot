package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import io.spiffe.springboot.web.SpiffePeerArgumentResolver;
import io.spiffe.springboot.web.SpiffePeerAuthorizationFilter;
import io.spiffe.springboot.web.SpiffePeerDenialListener;
import io.spiffe.springboot.web.SpiffePeerReactiveArgumentResolver;
import io.spiffe.springboot.web.SpiffePeerWebFilter;
import io.spiffe.springboot.web.SpiffeRuleAuthorizationPolicy;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.reactive.config.WebFluxConfigurer;
import org.springframework.web.reactive.result.method.annotation.ArgumentResolverConfigurer;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.ArrayList;
import java.util.List;

/**
 * Puts the mTLS caller's SPIFFE ID on every request, enforces spiffe.mtls.server.allowed-ids, and resolves @SpiffePeer.
 * <p>
 * Active when a {@link SpiffeIdentitySource} bean exists and {@code spiffe.enabled} is not {@code false}. In a servlet
 * web application it registers a {@link SpiffePeerAuthorizationFilter} (ordered ahead of Spring Security, and backing
 * off when a bean named {@code spiffePeerAuthorizationFilter} exists) and a {@link WebMvcConfigurer} adding
 * {@link SpiffePeerArgumentResolver}. In a reactive web application it registers a {@link SpiffePeerWebFilter}
 * (backing off when a bean of that type exists) and a {@link WebFluxConfigurer} adding
 * {@link SpiffePeerReactiveArgumentResolver}.
 * Both filters ask the {@link SpiffeAuthorizationPolicy} bean, by default a {@link SpiffeRuleAuthorizationPolicy} built
 * from {@code spiffe.mtls.server.allowed-ids} and {@code spiffe.mtls.server.rules}. They use
 * {@code spiffe.mtls.server.mode} and {@code spiffe.mtls.server.exclude-paths}, which defaults to everything under the
 * Actuator base path ({@code management.endpoints.web.base-path}) and the error page ({@code server.error.path}).
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeWebAutoConfiguration {

    /**
     * The policy the peer filters ask, built from {@code spiffe.mtls.server.allowed-ids} and
     * {@code spiffe.mtls.server.rules} unless the application defines a {@link SpiffeAuthorizationPolicy} of its own.
     * It reads the properties on every request, so it follows them when they are bound again.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication
    static class Policy {

        @Bean
        @ConditionalOnMissingBean(SpiffeAuthorizationPolicy.class)
        SpiffeRuleAuthorizationPolicy spiffeAuthorizationPolicy(SpiffeProperties properties) {
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            return new SpiffeRuleAuthorizationPolicy(() -> new SpiffeRuleAuthorizationPolicy.Settings(
                    server.getRules().stream().map(rule -> new SpiffeRuleAuthorizationPolicy.Rule(rule.getPaths(),
                            rule.getMethods(), rule.getAllowedIds())).toList(),
                    server.getAllowedIds()));
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass({ jakarta.servlet.Filter.class, WebMvcConfigurer.class, FilterRegistrationBean.class })
    static class Servlet {

        @Bean
        @ConditionalOnMissingBean(name = "spiffePeerAuthorizationFilter")
        FilterRegistrationBean<SpiffePeerAuthorizationFilter> spiffePeerAuthorizationFilter(SpiffeProperties properties,
                Environment environment, SpiffeAuthorizationPolicy policy,
                ObjectProvider<SpiffePeerDenialListener> denialListeners) {
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            SpiffePeerAuthorizationFilter filter = new SpiffePeerAuthorizationFilter(policy,
                    excludePaths(server, environment), server.getMode() == SpiffeProperties.Mtls.Server.Mode.AUDIT);
            filter.setDenialListeners(denialListeners.orderedStream().toList());
            FilterRegistrationBean<SpiffePeerAuthorizationFilter> registration = new FilterRegistrationBean<>(filter);
            // Ahead of Spring Security, so its filters can already see the peer ID.
            registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
            return registration;
        }

        @Bean
        WebMvcConfigurer spiffePeerWebMvcConfigurer() {
            return new WebMvcConfigurer() {
                @Override
                public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
                    resolvers.add(new SpiffePeerArgumentResolver());
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
    @ConditionalOnClass(WebFluxConfigurer.class)
    static class Reactive {

        @Bean
        @ConditionalOnMissingBean
        SpiffePeerWebFilter spiffePeerWebFilter(SpiffeProperties properties, Environment environment,
                SpiffeAuthorizationPolicy policy, ObjectProvider<SpiffePeerDenialListener> denialListeners) {
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            SpiffePeerWebFilter filter = new SpiffePeerWebFilter(policy, excludePaths(server, environment),
                    server.getMode() == SpiffeProperties.Mtls.Server.Mode.AUDIT);
            filter.setDenialListeners(denialListeners.orderedStream().toList());
            return filter;
        }

        @Bean
        WebFluxConfigurer spiffePeerWebFluxConfigurer() {
            return new WebFluxConfigurer() {
                @Override
                public void configureArgumentResolvers(ArgumentResolverConfigurer configurer) {
                    configurer.addCustomResolver(new SpiffePeerReactiveArgumentResolver());
                }
            };
        }
    }

    /**
     * The configured exclude paths, or by default everything under the Actuator base path, and the error page
     * ({@code server.error.path}, {@code /error} by default).
     * <p>
     * An Actuator base path of {@code /} adds no pattern: it would exclude the whole application.
     */
    static List<String> excludePaths(SpiffeProperties.Mtls.Server server, Environment environment) {
        if (server.getExcludePaths() != null) {
            return server.getExcludePaths();
        }
        List<String> paths = new ArrayList<>();
        String base = environment.getProperty("management.endpoints.web.base-path", "/actuator").strip();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        if (!base.isEmpty()) {
            paths.add((base.startsWith("/") ? base : "/" + base) + "/**");
        }
        String error = environment.getProperty("server.error.path", "/error").strip();
        paths.add(error.startsWith("/") ? error : "/" + error);
        return paths;
    }
}
