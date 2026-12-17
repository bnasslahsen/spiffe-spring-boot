package io.spiffe.springboot.autoconfigure.jwt;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.spiffe.springboot.jwt.SpiffeJwtDecoder;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.reactive.ReactiveOAuth2ResourceServerAutoConfiguration;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.util.ClassUtils;
import reactor.core.publisher.Mono;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Tests that JWT-SVIDs and an identity provider's tokens are accepted side by side, each by its own decoder only.
 *
 * @author bnasslahsen
 */
class SpiffeJwtCoexistenceTest {

    // Spring Boot 4.0 has it in a servlet sub-package, 4.1 and later in the parent package.
    private static final Class<?> SERVLET_RESOURCE_SERVER = resourceServerAutoConfiguration();

    // On Spring Boot 4.0 the resource server auto-configuration also builds a filter chain, which needs the web security
    // configuration these contexts leave out; SpiffeJwtCoexistenceIntegrationTest covers 4.0 in a full application.
    @BeforeEach
    void separateWebSecurityAutoConfiguration() {
        assumeTrue(ClassUtils.isPresent("org.springframework.boot.security.oauth2.server.resource.autoconfigure.web."
                + "OAuth2ResourceServerWebSecurityAutoConfiguration", getClass().getClassLoader()));
    }

    private static Class<?> resourceServerAutoConfiguration() {
        String base = "org.springframework.boot.security.oauth2.server.resource.autoconfigure.";
        ClassLoader loader = SpiffeJwtCoexistenceTest.class.getClassLoader();
        String name = ClassUtils.isPresent(base + "OAuth2ResourceServerAutoConfiguration", loader)
                ? base + "OAuth2ResourceServerAutoConfiguration" : base + "servlet.OAuth2ResourceServerAutoConfiguration";
        return ClassUtils.resolveClassName(name, loader);
    }

    static final KeyPair IDP = rsa();

    static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    private final WebApplicationContextRunner servlet = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeResourceServerAutoConfiguration.class,
                    SERVLET_RESOURCE_SERVER, SpiffeJwtCoexistenceAutoConfiguration.class))
            .withUserConfiguration(Source.class).withPropertyValues("spiffe.jwt.resource-server.audiences=orders");

    private final ReactiveWebApplicationContextRunner reactive = new ReactiveWebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeResourceServerAutoConfiguration.class,
                    ReactiveOAuth2ResourceServerAutoConfiguration.class, SpiffeJwtCoexistenceAutoConfiguration.class))
            .withUserConfiguration(Source.class).withPropertyValues("spiffe.jwt.resource-server.audiences=orders");

    @Test
    @DisplayName("with no other decoder the plain SPIFFE decoder is the only one, as before")
    void spiffeOnly() {
        this.servlet.run(context -> {
            assertThat(context).hasSingleBean(JwtDecoder.class);
            assertThat(context.getBean(JwtDecoder.class)).isExactlyInstanceOf(SpiffeJwtDecoder.class);
        });
    }

    @Test
    @DisplayName("an application decoder is kept: user tokens go to it, JWT-SVIDs to SPIFFE, and neither is tried on the other")
    void applicationDecoder() {
        this.servlet.withUserConfiguration(IdpDecoder.class).run(context -> {
            JwtDecoder decoder = context.getBean(JwtDecoder.class);
            IdpDecoder idp = context.getBean(IdpDecoder.class);
            assertThat(decoder).isInstanceOf(SpiffeRoutingJwtDecoder.class);
            assertThat(context.getBeansOfType(JwtDecoder.class)).hasSize(2);

            Jwt user = decoder.decode(userToken("alice", IDP));
            assertThat(user.getSubject()).isEqualTo("alice");
            assertThat(idp.calls).hasValue(1);

            Jwt workload = decoder.decode(svid(context, BOB, "orders"));
            assertThat(workload.getSubject()).isEqualTo(BOB);
            assertThat(idp.calls).as("the identity provider's decoder never sees a JWT-SVID").hasValue(1);
        });
    }

    @Test
    @DisplayName("a token cannot pick the weaker check: each forgery is refused by the decoder its subject selects")
    void noCrossAcceptance() {
        this.servlet.withUserConfiguration(IdpDecoder.class).run(context -> {
            JwtDecoder decoder = context.getBean(JwtDecoder.class);
            IdpDecoder idp = context.getBean(IdpDecoder.class);

            // Signed by the identity provider, but claiming a workload identity: SPIFFE refuses it.
            String forged = userToken(BOB, IDP);
            assertThatThrownBy(() -> decoder.decode(forged)).isInstanceOf(BadJwtException.class);
            assertThat(idp.calls).as("not offered to the identity provider's decoder afterwards").hasValue(0);

            // A JWT-SVID for another audience: refused, and not retried as a user token.
            String otherAudience = svid(context, BOB, "billing");
            assertThatThrownBy(() -> decoder.decode(otherAudience)).isInstanceOf(BadJwtException.class);
            assertThat(idp.calls).hasValue(0);

            // A user token signed by an unknown key: the identity provider's decoder refuses it.
            String unknownKey = userToken("alice", rsa());
            assertThatThrownBy(() -> decoder.decode(unknownKey)).isInstanceOf(JwtException.class);
            assertThat(idp.calls).hasValue(1);

            // Not a JWT: goes to the other decoder, which refuses it.
            assertThatThrownBy(() -> decoder.decode("not-a-jwt")).isInstanceOf(JwtException.class);
        });
    }

    @Test
    @DisplayName("Spring Boot's decoder for jwk-set-uri or issuer-uri is kept, with the routing decoder in front")
    void springBootDecoder() {
        for (String property : List.of("spring.security.oauth2.resourceserver.jwt.jwk-set-uri=https://idp.example/jwks",
                "spring.security.oauth2.resourceserver.jwt.issuer-uri=https://idp.example")) {
            this.servlet.withPropertyValues(property).run(context -> {
                assertThat(context).doesNotHaveBean(SpiffeJwtDecoder.class);
                assertThat(context.getBeansOfType(JwtDecoder.class)).hasSize(2);
                JwtDecoder primary = context.getBean(JwtDecoder.class);
                assertThat(primary).isInstanceOf(SpiffeRoutingJwtDecoder.class);
                assertThat(primary.decode(svid(context, BOB, "orders")).getSubject()).isEqualTo(BOB);
            });
        }
    }

    @Test
    @DisplayName("coexist=false restores the SPIFFE decoder alone: Spring Boot's backs off and an application's is left as is")
    void coexistOff() {
        this.servlet.withPropertyValues("spiffe.jwt.resource-server.coexist=false",
                "spring.security.oauth2.resourceserver.jwt.jwk-set-uri=https://idp.example/jwks").run(context -> {
                    assertThat(context).hasSingleBean(JwtDecoder.class);
                    assertThat(context.getBean(JwtDecoder.class)).isExactlyInstanceOf(SpiffeJwtDecoder.class);
                });
        this.servlet.withPropertyValues("spiffe.jwt.resource-server.coexist=false").withUserConfiguration(IdpDecoder.class)
                .run(context -> {
                    assertThat(context).hasSingleBean(JwtDecoder.class);
                    assertThat(context.getBean(JwtDecoder.class)).isNotInstanceOf(SpiffeRoutingJwtDecoder.class);
                });
    }

    @Test
    @DisplayName("an application that already has several decoders, or its own SPIFFE decoder, is left alone")
    void staysOut() {
        this.servlet.withUserConfiguration(IdpDecoder.class, SecondDecoder.class).run(context -> assertThat(context)
                .hasNotFailed().doesNotHaveBean(SpiffeRoutingJwtDecoder.class));
        this.servlet.withUserConfiguration(OwnSpiffeDecoder.class).run(context -> assertThat(context).hasNotFailed()
                .hasSingleBean(JwtDecoder.class).doesNotHaveBean(SpiffeRoutingJwtDecoder.class));
    }

    @Test
    @DisplayName("nothing is combined unless spiffe.jwt.resource-server.audiences is set")
    void notActivated() {
        new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SpiffeResourceServerAutoConfiguration.class,
                        SERVLET_RESOURCE_SERVER, SpiffeJwtCoexistenceAutoConfiguration.class))
                .withUserConfiguration(Source.class, IdpDecoder.class).run(context -> assertThat(context)
                        .hasSingleBean(JwtDecoder.class).doesNotHaveBean(SpiffeRoutingJwtDecoder.class));
    }

    @Test
    @DisplayName("reactive: an application decoder is kept and both kinds of token are accepted")
    void reactiveApplicationDecoder() {
        this.reactive.withUserConfiguration(ReactiveIdpDecoder.class).run(context -> {
            ReactiveJwtDecoder decoder = context.getBean(ReactiveJwtDecoder.class);
            assertThat(decoder).isInstanceOf(SpiffeRoutingReactiveJwtDecoder.class);
            assertThat(context.getBeansOfType(ReactiveJwtDecoder.class)).hasSize(2);

            assertThat(decoder.decode(userToken("alice", IDP)).block(Duration.ofSeconds(5)).getSubject()).isEqualTo("alice");
            assertThat(decoder.decode(svid(context, BOB, "orders")).block(Duration.ofSeconds(5)).getSubject()).isEqualTo(BOB);
            Mono<Jwt> forged = decoder.decode(userToken(BOB, IDP));
            assertThatThrownBy(() -> forged.block(Duration.ofSeconds(5))).isInstanceOf(BadJwtException.class);
        });
    }

    @Test
    @DisplayName("reactive: Spring Boot's decoder is kept; with no other decoder the plain SPIFFE one stands alone")
    void reactiveSpringBootDecoder() {
        this.reactive.withPropertyValues("spring.security.oauth2.resourceserver.jwt.jwk-set-uri=https://idp.example/jwks")
                .run(context -> {
                    assertThat(context.getBeansOfType(ReactiveJwtDecoder.class)).hasSize(2);
                    assertThat(context.getBean(ReactiveJwtDecoder.class)).isInstanceOf(SpiffeRoutingReactiveJwtDecoder.class);
                });
        this.reactive.run(context -> assertThat(context).hasSingleBean(ReactiveJwtDecoder.class)
                .doesNotHaveBean(SpiffeRoutingReactiveJwtDecoder.class));
    }

    private static String svid(org.springframework.beans.factory.BeanFactory context, String subject, String audience) {
        return context.getBean(TestIdentitySource.class).minter().mint(subject, List.of(audience), Duration.ofMinutes(5));
    }

    static String userToken(String subject, KeyPair key) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), new JWTClaimsSet.Builder().subject(subject)
                    .issuer("https://idp.example").expirationTime(Date.from(Instant.now().plusSeconds(300))).build());
            jwt.sign(new RSASSASigner((RSAPrivateKey) key.getPrivate()));
            return jwt.serialize();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    static KeyPair rsa() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Source {

        @Bean(destroyMethod = "close")
        TestIdentitySource spiffeIdentitySource() {
            return new TestIdentitySource(TestPki.forTrustDomain("example.org"), "spiffe://example.org/ns/demo/sa/api");
        }
    }

    /** Stands for the application's identity provider: validates RS256 tokens against one public key. */
    @Configuration(proxyBeanMethods = false)
    static class IdpDecoder {

        final AtomicInteger calls = new AtomicInteger();

        @Bean
        JwtDecoder idpJwtDecoder() {
            JwtDecoder nimbus = NimbusJwtDecoder.withPublicKey((RSAPublicKey) IDP.getPublic()).build();
            return token -> {
                this.calls.incrementAndGet();
                return nimbus.decode(token);
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class SecondDecoder {

        @Bean
        @org.springframework.context.annotation.Primary
        JwtDecoder secondJwtDecoder() {
            return NimbusJwtDecoder.withPublicKey((RSAPublicKey) IDP.getPublic()).build();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class OwnSpiffeDecoder {

        @Bean
        SpiffeJwtDecoder ownSpiffeJwtDecoder(io.spiffe.springboot.core.jwt.SpiffeJwtValidator validator) {
            return new SpiffeJwtDecoder(validator);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class ReactiveIdpDecoder {

        @Bean
        ReactiveJwtDecoder idpReactiveJwtDecoder() {
            return NimbusReactiveJwtDecoder.withPublicKey((RSAPublicKey) IDP.getPublic()).build();
        }
    }
}
