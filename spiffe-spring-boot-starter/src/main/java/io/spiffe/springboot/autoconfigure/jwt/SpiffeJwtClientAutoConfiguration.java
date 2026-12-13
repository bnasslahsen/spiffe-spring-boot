package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.jwt.SpiffeJwtAudienceResolver;
import io.spiffe.springboot.jwt.SpiffeJwtClientHttpRequestInterceptor;
import io.spiffe.springboot.jwt.SpiffeJwtExchangeFilterFunction;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.source.InvalidConfigurationPropertyValueException;
import org.springframework.boot.restclient.RestClientCustomizer;
import org.springframework.boot.restclient.RestTemplateCustomizer;
import org.springframework.boot.webclient.WebClientCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;

/**
 * Contributes JWT-SVID bearer interceptors for RestClient/RestTemplate and WebClient, applied globally only when
 * spiffe.jwt.client.auto-apply=true.
 * <p>
 * Active when a {@link SpiffeIdentitySource} bean exists and {@code spiffe.enabled} is not {@code false}. A
 * {@link SpiffeJwtClientHttpRequestInterceptor} is registered when {@code spring-web} is present and a
 * {@link SpiffeJwtExchangeFilterFunction} when WebFlux's {@code WebClient} is present, each backing off if the
 * application defines its own bean of that type. Without {@code auto-apply}, applications add them to the clients
 * that need them; with it, Spring Boot's {@code RestClient}, {@code RestTemplate} and {@code WebClient} customizers
 * add them to every client built from Boot's builders.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeJwtClientAutoConfiguration {

    /**
     * Creates the {@link SpiffeJwtAudienceResolver} from {@code spiffe.jwt.client.default-audience} and
     * {@code spiffe.jwt.client.audiences}, unless the application defines its own.
     * <p>
     * A default audience is refused together with {@code spiffe.jwt.client.auto-apply}: every client Spring Boot builds
     * would then send a JWT-SVID to every host it calls, third parties included, and a JWT-SVID is a bearer token.
     *
     * @param properties the SPIFFE configuration properties
     * @return the audience resolver
     * @throws InvalidConfigurationPropertyValueException if a default audience is set with {@code auto-apply}
     */
    @Bean
    @ConditionalOnMissingBean
    public SpiffeJwtAudienceResolver spiffeJwtAudienceResolver(SpiffeProperties properties) {
        SpiffeProperties.Jwt.Client client = properties.getJwt().getClient();
        String defaultAudience = client.getDefaultAudience();
        if (client.isAutoApply() && defaultAudience != null && !defaultAudience.isBlank()) {
            throw new InvalidConfigurationPropertyValueException("spiffe.jwt.client.default-audience", defaultAudience,
                    "With spiffe.jwt.client.auto-apply=true, a default audience would send a JWT-SVID to every host "
                            + "the application calls. Name the hosts in spiffe.jwt.client.audiences.<host> instead.");
        }
        return new SpiffeJwtAudienceResolver(defaultAudience, client.getAudiences());
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(ClientHttpRequestInterceptor.class)
    static class Blocking {

        @Bean
        @ConditionalOnMissingBean
        SpiffeJwtClientHttpRequestInterceptor spiffeJwtClientHttpRequestInterceptor(SpiffeIdentitySource source,
                SpiffeJwtAudienceResolver audiences) {
            return new SpiffeJwtClientHttpRequestInterceptor(source, audiences);
        }

        @Configuration(proxyBeanMethods = false)
        @ConditionalOnClass(RestClientCustomizer.class)
        @ConditionalOnBooleanProperty(name = "spiffe.jwt.client.auto-apply")
        static class AutoApply {

            @Bean
            RestClientCustomizer spiffeJwtRestClientCustomizer(SpiffeJwtClientHttpRequestInterceptor interceptor) {
                return builder -> builder.requestInterceptor(interceptor);
            }

            @Bean
            @SuppressWarnings({ "removal", "java:S5738" }) // kept while Boot still ships RestTemplate support
            RestTemplateCustomizer spiffeJwtRestTemplateCustomizer(SpiffeJwtClientHttpRequestInterceptor interceptor) {
                return template -> template.getInterceptors().add(interceptor);
            }
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(ExchangeFilterFunction.class)
    static class Reactive {

        @Bean
        @ConditionalOnMissingBean
        SpiffeJwtExchangeFilterFunction spiffeJwtExchangeFilterFunction(SpiffeIdentitySource source,
                SpiffeJwtAudienceResolver audiences) {
            return new SpiffeJwtExchangeFilterFunction(source, audiences);
        }

        @Configuration(proxyBeanMethods = false)
        @ConditionalOnClass(WebClientCustomizer.class)
        @ConditionalOnBooleanProperty(name = "spiffe.jwt.client.auto-apply")
        static class AutoApply {

            @Bean
            WebClientCustomizer spiffeJwtWebClientCustomizer(SpiffeJwtExchangeFilterFunction filter) {
                return builder -> builder.filter(filter);
            }
        }
    }
}
