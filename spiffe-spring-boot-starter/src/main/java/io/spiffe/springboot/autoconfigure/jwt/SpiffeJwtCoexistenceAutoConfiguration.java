package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.core.jwt.SpiffeJwtValidator;
import io.spiffe.springboot.jwt.SpiffeJwtDecoder;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import reactor.core.publisher.Mono;

import java.util.Arrays;

/**
 * Lets JWT-SVIDs and an identity provider's tokens be accepted side by side.
 * <p>
 * Active when {@code spiffe.jwt.resource-server.audiences} is set (so a {@link SpiffeJwtValidator} exists) and
 * {@code spiffe.jwt.resource-server.coexist} is not {@code false}. It runs after Spring Boot's OAuth2 resource server
 * auto-configuration. If the application then has exactly one other decoder, its own bean or the one Spring Boot
 * built from {@code spring.security.oauth2.resourceserver.jwt.*}, this registers a {@code @Primary}
 * {@link SpiffeRoutingJwtDecoder} (or its reactive counterpart) in front of it: JWT-SVIDs are validated against the
 * SPIFFE trust bundles, every other token by the existing decoder, which is left untouched.
 * <p>
 * With no other decoder, {@link SpiffeResourceServerAutoConfiguration} has already registered the plain
 * {@link SpiffeJwtDecoder} and nothing is added here. With several, the application is already choosing between
 * decoders and the starter stays out.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeResourceServerAutoConfiguration.class,
        afterName = { "org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration",
                // Spring Boot 4.0's name for the servlet one.
                "org.springframework.boot.security.oauth2.server.resource.autoconfigure.servlet.OAuth2ResourceServerAutoConfiguration",
                "org.springframework.boot.security.oauth2.server.resource.autoconfigure.reactive.ReactiveOAuth2ResourceServerAutoConfiguration" })
@ConditionalOnClass(JwtDecoder.class)
@ConditionalOnBean(SpiffeJwtValidator.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@ConditionalOnBooleanProperty(name = "spiffe.jwt.resource-server.coexist", matchIfMissing = true)
public class SpiffeJwtCoexistenceAutoConfiguration {

    private SpiffeJwtCoexistenceAutoConfiguration() {
    }

    private static <T> T other(ListableBeanFactory beanFactory, Class<T> type, String self) {
        String name = Arrays.stream(beanFactory.getBeanNamesForType(type, true, false))
                .filter(candidate -> !candidate.equals(self)).findFirst()
                .orElseThrow(() -> new IllegalStateException("no " + type.getSimpleName() + " to combine with"));
        return beanFactory.getBean(name, type);
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    static class Servlet {

        static final String NAME = "spiffeRoutingJwtDecoder";

        @Bean(NAME)
        @Primary
        @ConditionalOnSingleOtherDecoder(type = JwtDecoder.class)
        SpiffeRoutingJwtDecoder spiffeRoutingJwtDecoder(SpiffeJwtValidator validator, ListableBeanFactory beanFactory) {
            return new SpiffeRoutingJwtDecoder(new SpiffeJwtDecoder(validator), other(beanFactory, JwtDecoder.class, NAME));
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
    @ConditionalOnClass(Mono.class)
    static class Reactive {

        static final String NAME = "spiffeRoutingReactiveJwtDecoder";

        @Bean(NAME)
        @Primary
        @ConditionalOnSingleOtherDecoder(type = ReactiveJwtDecoder.class)
        SpiffeRoutingReactiveJwtDecoder spiffeRoutingReactiveJwtDecoder(SpiffeJwtValidator validator,
                ListableBeanFactory beanFactory) {
            return new SpiffeRoutingReactiveJwtDecoder(new SpiffeReactiveJwtDecoder(new SpiffeJwtDecoder(validator)),
                    other(beanFactory, ReactiveJwtDecoder.class, NAME));
        }
    }
}
