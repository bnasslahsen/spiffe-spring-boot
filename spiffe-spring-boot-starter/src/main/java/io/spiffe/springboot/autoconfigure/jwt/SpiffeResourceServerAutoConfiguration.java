package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.jwt.SpiffeJwtValidator;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.jwt.SpiffeJwtDecoder;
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

import java.util.List;
import java.util.Set;

/**
 * Validates bearer JWT-SVIDs for Spring Security's resource server once spiffe.jwt.resource-server.audiences is set.
 * <p>
 * Active when Spring Security's {@link JwtDecoder} is on the classpath, a {@link SpiffeIdentitySource} bean exists,
 * {@code spiffe.enabled} is not {@code false}, and {@code spiffe.jwt.resource-server.audiences} has at least one
 * entry. Runs before Spring Boot's OAuth2 resource server auto-configurations. In a servlet application it registers a
 * {@link SpiffeJwtDecoder}; in a reactive one, a {@link SpiffeReactiveJwtDecoder} that runs the same validation on
 * the bounded-elastic scheduler.
 * <p>
 * That plain decoder is for applications whose only bearer tokens are JWT-SVIDs. It is not registered when the
 * application defines its own decoder of that kind, or when Spring Boot is configured to build one for an identity
 * provider ({@code spring.security.oauth2.resourceserver.jwt.jwk-set-uri}, {@code issuer-uri} or
 * {@code public-key-location}): {@link SpiffeJwtCoexistenceAutoConfiguration} then puts a routing decoder in front of
 * that one, so both kinds of token are accepted. With {@code spiffe.jwt.resource-server.coexist=false} the plain
 * decoder is registered ahead of Spring Boot's instead, which backs off.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class,
        beforeName = { "org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration",
                // Spring Boot 4.0's name for the servlet one.
                "org.springframework.boot.security.oauth2.server.resource.autoconfigure.servlet.OAuth2ResourceServerAutoConfiguration",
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
        // An empty list accepts the workload's own trust domain only, not the federated ones.
        List<String> allowedIds = rs.getAllowedIds().isEmpty()
                ? List.of(source.spiffeId().getTrustDomain().toIdString()) : rs.getAllowedIds();
        return new SpiffeJwtValidator(() -> source.jwtBundles().orElseThrow(() -> new SpiffeIdentityException(
                "the " + source.sourceType() + " identity source has no JWT bundles to validate JWT-SVIDs with")),
                Set.copyOf(rs.getAudiences()), SpiffeIdMatcher.of(allowedIds));
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    static class Servlet {

        @Bean
        @ConditionalOnMissingBean(JwtDecoder.class)
        @Conditional(OnIdentityProviderJwtDecoderCondition.None.class)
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
        @Conditional(OnIdentityProviderJwtDecoderCondition.None.class)
        SpiffeReactiveJwtDecoder spiffeReactiveJwtDecoder(SpiffeJwtValidator validator) {
            return new SpiffeReactiveJwtDecoder(new SpiffeJwtDecoder(validator));
        }
    }
}
