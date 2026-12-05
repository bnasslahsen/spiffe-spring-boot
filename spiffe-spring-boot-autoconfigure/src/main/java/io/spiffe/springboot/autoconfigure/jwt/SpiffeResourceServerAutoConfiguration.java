package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.jwt.SpiffeJwtValidator;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.Set;

/**
 * Validates bearer JWT-SVIDs for Spring Security's resource server once spiffe.jwt.resource-server.audiences is set.
 * <p>
 * Active when Spring Security's {@link JwtDecoder} is on the classpath, a {@link SpiffeIdentitySource} bean exists,
 * {@code spiffe.enabled} is not {@code false}, and {@code spiffe.jwt.resource-server.audiences} has at least one
 * entry. Runs before Spring Boot's OAuth2 resource
 * server auto-configurations, so its decoder wins over an issuer-based one. In a servlet application it registers a
 * {@link SpiffeJwtDecoder}; in a reactive one, a {@link ReactiveJwtDecoder} that runs the same validation on the
 * bounded-elastic scheduler. Each backs off if the application defines its own decoder of that kind.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class,
        beforeName = { "org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration",
                "org.springframework.boot.security.oauth2.server.resource.autoconfigure.reactive.ReactiveOAuth2ResourceServerAutoConfiguration" })
@ConditionalOnClass(JwtDecoder.class)
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@Conditional(OnJwtResourceServerCondition.class)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeResourceServerAutoConfiguration {

    /**
     * Creates the {@link SpiffeJwtValidator} checking inbound JWT-SVIDs against the identity source's live JWT bundles,
     * {@code spiffe.jwt.resource-server.audiences} and {@code spiffe.jwt.resource-server.allowed-ids}, unless the
     * application defines its own.
     * <p>
     * The JWT bundles are read on every validation. If the identity source has none, each validation fails with a
     * {@link SpiffeIdentityException}, which {@link SpiffeJwtDecoder} reports as a {@code JwtException}.
     *
     * @param source     the identity source providing the JWT bundles
     * @param properties the SPIFFE configuration properties
     * @return the JWT-SVID validator
     * @throws IllegalArgumentException if an allowed SPIFFE ID pattern does not start with {@code spiffe://}, or no
     *                                  audience is configured
     * @throws io.spiffe.exception.InvalidSpiffeIdException if an allowed SPIFFE ID pattern is otherwise not a valid
     *                                  SPIFFE ID or trust domain
     */
    @Bean
    @ConditionalOnMissingBean
    public SpiffeJwtValidator spiffeJwtValidator(SpiffeIdentitySource source, SpiffeProperties properties) {
        SpiffeProperties.Jwt.ResourceServer rs = properties.getJwt().getResourceServer();
        return new SpiffeJwtValidator(() -> source.jwtBundles().orElseThrow(() -> new SpiffeIdentityException(
                "the " + source.sourceType() + " identity source has no JWT bundles to validate JWT-SVIDs with")),
                Set.copyOf(rs.getAudiences()), SpiffeIdMatcher.of(rs.getAllowedIds()));
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    static class Servlet {

        @Bean
        @ConditionalOnMissingBean(JwtDecoder.class)
        SpiffeJwtDecoder spiffeJwtDecoder(SpiffeJwtValidator validator) {
            return new SpiffeJwtDecoder(validator);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
    @ConditionalOnClass(Mono.class)
    static class Reactive {

        @Bean
        @ConditionalOnMissingBean(ReactiveJwtDecoder.class)
        ReactiveJwtDecoder spiffeReactiveJwtDecoder(SpiffeJwtValidator validator) {
            SpiffeJwtDecoder decoder = new SpiffeJwtDecoder(validator);
            return token -> Mono.fromCallable(() -> decoder.decode(token)).subscribeOn(Schedulers.boundedElastic());
        }
    }
}
